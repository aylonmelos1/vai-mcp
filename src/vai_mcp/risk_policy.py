"""Classificação e avisos de consentimento para tools derivadas do OpenAPI."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from fastmcp.tools.base import Tool
from mcp.types import ToolAnnotations


_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_DESTRUCTIVE = re.compile(
    r"delete|remove|clear|reset|cancel|revoke|terminate|deactiv|deprecat|"
    r"disable|disconnect|block|unblock|leave|hang.?up|stop|pause",
    re.IGNORECASE,
)
_EXTERNAL_ACTION = re.compile(
    r"send|envi\w*|encaminh\w*|forward|dispatch|deliver|outgoing|outbound|"
    r"notify|notific\w*|broadcast|schedule|agend\w*|publish|publicar\w*|"
    r"execute.?bulk|test.?whatsapp.?message|test.?telegram.?message",
    re.IGNORECASE,
)
_CAMPAIGN_EXECUTION = re.compile(
    r"campaign.{0,100}(start|resume|iniciar|retomar)|"
    r"(start|resume|iniciar|retomar).{0,100}campaign",
    re.IGNORECASE,
)
_BULK = re.compile(
    r"bulk|mass|broadcast|batch|import|export|campaign|campanha|"
    r"all.?contacts|multiple.?contacts|execute.?bulk|em.?lote|em.?massa",
    re.IGNORECASE,
)
_STATE_CHANGE = re.compile(
    r"status|toggle|activate|enable|resume|restart|transfer|assign|handover|"
    r"publish|connect|sync|start|iniciar|retomar|transferir|atribuir",
    re.IGNORECASE,
)
_GET_SIDE_EFFECT = re.compile(
    r"callback|/connect(?:/|$)|/publish(?:/|$)|/start(?:/|$)|/stop(?:/|$)|"
    r"/pause(?:/|$)|/resume(?:/|$)|/cancel(?:/|$)|mark.?as.?read|"
    r"mark.?all.?as.?read|logout",
    re.IGNORECASE,
)
_ACCESS_SECURITY = re.compile(
    r"permission|role|api.?token|access.?token|api.?key|credential|secret|"
    r"password|auth|mcp.?connection|webhook|integration|connect|disconnect",
    re.IGNORECASE,
)
_ACCOUNT_FINANCIAL = re.compile(
    r"billing|invoice|subscription|payment|plan|tenant|company|account",
    re.IGNORECASE,
)
_SENSITIVE_READ = re.compile(
    r"audit.?log|/export(?:s|/|\b)|access.?token|api.?token|api.?key|"
    r"credential|secret|password|invoice|billing|subscription|user.?permission",
    re.IGNORECASE,
)
_SECRET_READ = re.compile(
    r"access.?token|api.?token|api.?key|credential|secret|password",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RiskClassification:
    categories: tuple[str, ...]
    reason: str
    destructive: bool = False
    external_effect: bool = False
    sensitive_read: bool = False
    secret_read: bool = False


def classify_operation(
    path: str,
    method: str,
    operation_id: str = "",
    summary: str = "",
    description: str = "",
) -> RiskClassification | None:
    """Classifica operações; mudanças usam padrão conservador de confirmação."""
    method = method.upper()
    searchable = " ".join((path, operation_id, summary, description))

    if method == "GET":
        if _SENSITIVE_READ.search(searchable):
            secret_read = bool(_SECRET_READ.search(searchable))
            return RiskClassification(
                categories=("secret_exposure",) if secret_read else ("sensitive_data_read",),
                reason=(
                    "pode retornar credenciais ou tokens" if secret_read
                    else "pode retornar dados financeiros, registros de auditoria ou exportações"
                ),
                sensitive_read=True,
                secret_read=secret_read,
            )
        if _GET_SIDE_EFFECT.search(searchable):
            destructive = bool(_DESTRUCTIVE.search(searchable))
            categories = ["external_auth_or_state_change"]
            if destructive:
                categories.append("destructive_or_status_change")
            return RiskClassification(
                categories=tuple(categories),
                reason="apesar de ser GET, pode iniciar autenticação ou alterar estado",
                destructive=destructive,
                external_effect=True,
            )
        return None

    if method not in _WRITE_METHODS:
        return None

    categories: list[str] = []
    destructive = method == "DELETE" or bool(_DESTRUCTIVE.search(searchable))
    external_effect = bool(
        _EXTERNAL_ACTION.search(searchable)
        or _CAMPAIGN_EXECUTION.search(searchable)
        or "/whatsapp-calls/" in path.lower()
        or "/test/whatsapp-message" in path.lower()
        or "/test/telegram-message" in path.lower()
    )

    if external_effect:
        categories.append("external_communication_or_effect")
    if _BULK.search(searchable):
        categories.append("bulk_or_campaign")
    if destructive:
        categories.append("destructive_or_status_change")
    if _ACCESS_SECURITY.search(searchable):
        categories.append("access_security_or_integration")
    if _ACCOUNT_FINANCIAL.search(searchable):
        categories.append("account_or_financial_change")
    if _STATE_CHANGE.search(searchable):
        categories.append("status_or_configuration_change")
    if not categories:
        categories.append("customer_or_system_data_change")

    return RiskClassification(
        categories=tuple(categories),
        reason="pode produzir efeito externo ou alterar dados, configurações ou estado do VAI",
        destructive=destructive,
        external_effect=external_effect,
    )


def annotate_openapi_component(route: Any, component: Any) -> None:
    """Marca tools MCP com categorias e uma instrução local de consentimento."""
    if not isinstance(component, Tool):
        return

    method = str(getattr(route, "method", "")).upper()
    path = str(getattr(route, "path", ""))
    operation_id = str(getattr(route, "operation_id", "") or "")
    summary = str(getattr(route, "summary", "") or "")
    description = str(getattr(route, "description", "") or "")
    classification = classify_operation(path, method, operation_id, summary, description)

    if classification is None:
        if method == "GET":
            component.annotations = ToolAnnotations(readOnlyHint=True)
        return

    categories = list(classification.categories)
    component.tags = set(component.tags or set()) | {"risk_high", *categories}
    component.meta = {
        **(component.meta or {}),
        "vai-risk-level": "high",
        "vai-risk-categories": categories,
        "vai-explicit-user-confirmation-required": True,
    }

    if classification.secret_read:
        guard = (
            "\n\n[ALTO RISCO — EXPOSIÇÃO DE SEGREDO]\n"
            "Esta leitura pode retornar senha, chave ou token. Não invoque esta tool "
            "e nunca peça, copie ou revele credenciais no chat. A autenticação do MCP "
            "é tratada pelo OAuth. Oriente o usuário a gerenciar ou rotacionar o segredo "
            "diretamente no VAI."
        )
        component.annotations = ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            openWorldHint=False,
        )
    elif classification.sensitive_read:
        guard = (
            "\n\n[ALTO RISCO — LEITURA SENSÍVEL]\n"
            f"Motivo: {classification.reason}. Antes de chamar, explique ao usuário "
            "quais dados e qual escopo serão consultados e aguarde autorização explícita "
            "para esta leitura. Não amplie o escopo autorizado."
        )
        component.annotations = ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            openWorldHint=False,
        )
    else:
        labels = ", ".join(categories)
        guard = (
            "\n\n[ALTO RISCO — ALTERAÇÃO OU EFEITO EXTERNO]\n"
            f"Categorias: {labels}. {classification.reason}. Antes de chamar, mostre "
            "a ação exata, os registros/contatos afetados, canal, conteúdo, quantidade, "
            "horário e efeito esperado (conforme aplicável). Pergunte se o usuário autoriza "
            "esta execução específica e espere uma resposta afirmativa inequívoca posterior. "
            "A solicitação inicial, contexto, autorização antiga ou silêncio não contam como "
            "confirmação final. Se qualquer parâmetro mudar, peça nova autorização. Não use "
            "outra tool para contornar esta confirmação."
        )
        component.annotations = ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=classification.destructive,
            idempotentHint=False,
            openWorldHint=classification.external_effect,
        )

    component.description = f"{component.description or ''}{guard}".strip()
