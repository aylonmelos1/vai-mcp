"""Ponte entre o contexto OAuth do MCP e o header Authorization enviado ao VAI."""
from __future__ import annotations

import httpx

from mcp.server.auth.middleware.auth_context import get_access_token

from .config import Settings
from .vai_client import TokenService


def current_sid() -> str | None:
    """sid da sessão VAI do usuário autenticado no request MCP atual."""
    token = get_access_token()
    if token is None:
        return None
    return getattr(token, "subject", None)


def _validated_token(token: object) -> str:
    """Valida o formato mínimo do token antes de colocá-lo em Authorization."""
    if not isinstance(token, str):
        raise RuntimeError(f"Token VAI inválido: esperado str, recebido {type(token).__name__}.")
    token = token.strip()
    if not token:
        raise RuntimeError("Token VAI vazio.")
    try:
        token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise RuntimeError(
            "Token VAI contém caracteres não-ASCII; verifique a resposta de /auth/login "
            "ou a variável VAI_ACCESS_TOKEN."
        ) from exc
    return token


class VaiBearerAuth(httpx.Auth):
    """Injeta `Authorization: Bearer <vai_token>` em cada request ao VAI.

    O token é resolvido a partir da sessão do usuário autenticado no request MCP
    (contextvar do SDK). No modo stdio/sem-OAuth, usa um token fixo de config.
    """

    requires_response_body = False

    def __init__(self, token_service: TokenService, settings: Settings):
        self._token_service = token_service
        self._settings = settings

    def auth_flow(self, request: httpx.Request):
        # Usado apenas por clientes síncronos; aqui só o token fixo (sem sessão).
        token = self._settings.vai_access_token
        if token:
            token = _validated_token(token)
            request.headers["Authorization"] = f"Bearer {token}"
        yield request

    async def async_auth_flow(self, request: httpx.Request):
        sid = current_sid()
        token = await self._token_service.get_vai_token(sid) if sid else None
        if not token:
            token = self._settings.vai_access_token
        if token:
            token = _validated_token(token)
            request.headers["Authorization"] = f"Bearer {token}"
        yield request
