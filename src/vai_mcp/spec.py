"""Carrega e sanitiza o OpenAPI do VAI e gera nomes de tools legíveis."""
from __future__ import annotations

import copy
import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx

from .config import Settings

logger = logging.getLogger("vai_mcp.spec")

# Caminhos comuns onde o NestJS expõe o JSON do Swagger. /docs é aceito como
# fallback porque o VAI também embute o swaggerDoc diretamente no HTML da UI.
_DEFAULT_SPEC_PATHS = [
    "{base}/swagger-json",
    "{base}/api-json",
    "{base}/swagger/json",
    "{base}/docs-json",
    "{base}/docs",
]

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def camel_to_snake(name: str) -> str:
    s = re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
    s = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return s


def op_to_tool_name(operation_id: str) -> str:
    """Converte 'ContactsController_findAll' -> 'contacts_find_all'."""
    out: list[str] = []
    for part in operation_id.split("_"):
        s = camel_to_snake(part)
        if s.endswith("_controller"):
            s = s[: -len("_controller")]
        if s and s != "controller":
            out.append(s)
    return "_".join(out) or camel_to_snake(operation_id)


def build_mcp_names(spec: dict) -> dict[str, str]:
    """Mapeia cada operationId para um nome de tool amigável."""
    mapping: dict[str, str] = {}
    for path_item in (spec.get("paths") or {}).values():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() in _HTTP_METHODS and isinstance(op, dict) and op.get("operationId"):
                mapping[op["operationId"]] = op_to_tool_name(op["operationId"])
    return mapping


def _repair_arrays_missing_items(node: Any) -> int:
    """Torna schemas OpenAPI válidos quando `type: array` veio sem `items`.

    O Swagger atual do VAI possui casos aninhados assim (templates WhatsApp).
    `items: {}` mantém a intenção original — array de itens não especificados —
    sem inventar um tipo e sem impedir o parser do OpenAPI.
    """
    repaired = 0
    if isinstance(node, dict):
        if node.get("type") == "array" and "items" not in node:
            node["items"] = {}
            repaired += 1
        for value in node.values():
            repaired += _repair_arrays_missing_items(value)
    elif isinstance(node, list):
        for value in node:
            repaired += _repair_arrays_missing_items(value)
    return repaired


def _normalize_path_parameters(spec: dict) -> int:
    """Corrige variáveis `{x}` da rota ausentes ou marcadas como query params.

    O Swagger do VAI contém rotas em que o placeholder existe no path mas o
    parâmetro foi omitido (ou declarado `in: query`). Sem esta correção o MCP
    cria tools que não conseguem montar a URL correta.
    """
    repairs = 0
    for route, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        placeholders = re.findall(r"\{([^{}]+)\}", route)
        if not placeholders:
            continue

        inherited = path_item.get("parameters") or []
        for method, op in path_item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue

            op_params = op.setdefault("parameters", [])
            all_params = [p for p in [*inherited, *op_params] if isinstance(p, dict)]

            for name in placeholders:
                # Prefer an operation-level declaration, then inherited.
                matching = [p for p in all_params if p.get("name") == name]
                if matching:
                    param = matching[0]
                    if param.get("in") != "path":
                        param["in"] = "path"
                        repairs += 1
                    if param.get("required") is not True:
                        param["required"] = True
                        repairs += 1
                    if not isinstance(param.get("schema"), dict) or not param.get("schema"):
                        param["schema"] = {"type": "string"}
                        repairs += 1
                    continue

                op_params.append(
                    {
                        "name": name,
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                )
                repairs += 1
    return repairs


def _repair_empty_query_parameter_schemas(spec: dict) -> int:
    """Tipa query params sem schema do Swagger como string.

    No spec atual isso ocorre apenas em filtros textuais de `/tags` (`color` e
    `name`). Um schema vazio vira `Any` na tool; string representa corretamente
    esses filtros e melhora a chamada gerada.
    """
    repaired = 0
    for path_item in (spec.get("paths") or {}).values():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            for param in op.get("parameters") or []:
                if not isinstance(param, dict) or param.get("in") != "query":
                    continue
                if param.get("schema") == {}:
                    param["schema"] = {"type": "string"}
                    repaired += 1
    return repaired


def audit_spec(spec: dict) -> dict[str, Any]:
    """Retorna diagnósticos estruturais sem alterar o spec."""
    operations = 0
    missing_path_parameters: list[dict[str, Any]] = []
    arrays_missing_items = 0
    empty_query_schemas = 0
    operation_ids: list[str] = []

    def walk(node: Any) -> None:
        nonlocal arrays_missing_items
        if isinstance(node, dict):
            if node.get("type") == "array" and "items" not in node:
                arrays_missing_items += 1
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(spec)

    for route, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        placeholders = set(re.findall(r"\{([^{}]+)\}", route))
        inherited = path_item.get("parameters") or []
        for method, op in path_item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            operations += 1
            oid = op.get("operationId")
            if oid:
                operation_ids.append(oid)
            params = [p for p in [*inherited, *(op.get("parameters") or [])] if isinstance(p, dict)]
            declared_path = {p.get("name") for p in params if p.get("in") == "path"}
            for name in sorted(placeholders - declared_path):
                missing_path_parameters.append(
                    {"method": method.upper(), "path": route, "operationId": oid, "parameter": name}
                )
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and p.get("in") == "query" and p.get("schema") == {}:
                    empty_query_schemas += 1

    duplicates = sorted({x for x in operation_ids if operation_ids.count(x) > 1})
    return {
        "operations": operations,
        "arrays_missing_items": arrays_missing_items,
        "missing_path_parameters": missing_path_parameters,
        "empty_query_schemas": empty_query_schemas,
        "duplicate_operation_ids": duplicates,
    }


def sanitize_spec(spec: dict, base_url: str) -> dict:
    """Corrige peculiaridades estruturais do spec gerado pelo VAI/NestJS.

    Importante: a validação dos *responses* é desabilitada no OpenAPIProvider do
    FastMCP (ver server.py), porque o payload real do VAI diverge do Swagger em
    forma, enums, nullability e paginação. Aqui corrigimos somente o necessário
    para gerar requests/tools corretamente — sem afrouxar request bodies.
    """
    if not isinstance(spec, dict):
        raise ValueError("OpenAPI inválido: não é um objeto JSON.")

    # Trabalhe em cópia para não surpreender callers/testes que reutilizem o dict.
    spec = copy.deepcopy(spec)
    spec.setdefault("openapi", "3.0.0")
    spec.setdefault("info", {"title": "VAI API", "version": "1.0"})
    spec.setdefault("paths", {})
    spec.setdefault("components", {}).setdefault("schemas", {})

    # O client downstream já é configurado com a URL do VAI. Colocar a URL
    # resolvida como primeiro server evita domínio antigo/stale vindo do Swagger.
    existing_servers = [
        s for s in (spec.get("servers") or [])
        if isinstance(s, dict) and s.get("url") and s.get("url") != base_url
    ]
    spec["servers"] = [{"url": base_url}, *existing_servers]

    arrays = _repair_arrays_missing_items(spec)
    path_repairs = _normalize_path_parameters(spec)
    query_repairs = _repair_empty_query_parameter_schemas(spec)

    post = audit_spec(spec)
    if post["missing_path_parameters"]:
        raise ValueError(
            "OpenAPI ainda contém path parameters inválidos após sanitização: "
            f"{post['missing_path_parameters'][:5]}"
        )
    if post["arrays_missing_items"]:
        raise ValueError("OpenAPI ainda contém arrays sem items após sanitização.")
    if post["duplicate_operation_ids"]:
        raise ValueError(
            "OpenAPI contém operationIds duplicados: " + ", ".join(post["duplicate_operation_ids"][:10])
        )

    logger.info(
        "OpenAPI sanitizado: %d operações; %d path params corrigidos; "
        "%d arrays sem items corrigidos; %d query schemas vazios tipados.",
        post["operations"],
        path_repairs,
        arrays,
        query_repairs,
    )
    return spec


def _extract_embedded_swagger_doc(text: str) -> dict | None:
    """Extrai `swaggerDoc: {...}` de uma página Swagger UI (JS/HTML)."""
    markers = ('"swaggerDoc"', "swaggerDoc")
    marker_pos = -1
    for marker in markers:
        marker_pos = text.find(marker)
        if marker_pos >= 0:
            break
    if marker_pos < 0:
        return None

    colon = text.find(":", marker_pos)
    if colon < 0:
        return None
    start = text.find("{", colon)
    if start < 0:
        return None

    depth = 0
    in_string = False
    escaped = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    value = json.loads(text[start : idx + 1])
                    return value if isinstance(value, dict) else None
                except json.JSONDecodeError:
                    return None
    return None


def _parse_spec_response(resp: httpx.Response) -> dict | None:
    """Aceita tanto JSON OpenAPI quanto Swagger UI com swaggerDoc embutido."""
    try:
        value = resp.json()
        if isinstance(value, dict) and ("openapi" in value or "swagger" in value or "paths" in value):
            return value
    except Exception:  # noqa: BLE001
        pass
    return _extract_embedded_swagger_doc(resp.text)


async def load_spec(settings: Settings, client: httpx.AsyncClient) -> dict:
    """Obtém o OpenAPI: URL configurada -> caminhos padrão -> arquivo local."""
    candidates: list[str] = []
    if settings.vai_openapi_url:
        candidates.append(settings.vai_openapi_url)
    else:
        base = settings.resolved_api_url
        candidates.extend(p.format(base=base) for p in _DEFAULT_SPEC_PATHS)

    for url in candidates:
        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                spec = _parse_spec_response(resp)
                if spec is not None:
                    logger.info("OpenAPI carregado de %s", url)
                    return sanitize_spec(spec, settings.resolved_api_url)
                logger.debug("%s respondeu 200, mas não continha um OpenAPI reconhecível.", url)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Falha ao buscar %s: %s", url, exc)

    path = settings.vai_openapi_file or "openapi.json"
    p = Path(path)
    if p.exists():
        logger.info("OpenAPI carregado do arquivo %s", p)
        return sanitize_spec(json.loads(p.read_text(encoding="utf-8")), settings.resolved_api_url)

    raise RuntimeError(
        "Não foi possível obter o OpenAPI do VAI. Defina VAI_OPENAPI_URL "
        "(JSON ou a própria página /docs), VAI_OPENAPI_FILE, ou garanta que a "
        f"API exponha um dos caminhos tentados: {candidates}."
    )
