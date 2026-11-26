"""Authorization Server OAuth 2.1 (com PKCE) que delega login à API VAI."""
from __future__ import annotations

import logging
import secrets
import time
import uuid
from typing import Any

import jwt as pyjwt
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    OAuthToken,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull
from fastmcp.server.auth import AccessToken, OAuthProvider

from .config import Settings
from .storage import Storage
from .vai_client import VaiClient

logger = logging.getLogger("vai_mcp.oauth")

ALGORITHM = "HS256"


class VaiOAuthProvider(OAuthProvider):
    """AS + RS embutidos. Emite tokens MCP cujo `sub` referencia a sessão VAI."""

    def __init__(
        self,
        settings: Settings,
        storage: Storage,
        vai: VaiClient,
        base_url: str,
    ):
        from mcp.server.auth.settings import ClientRegistrationOptions

        super().__init__(
            base_url=base_url,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            required_scopes=[],
        )
        self._settings = settings
        self._storage = storage
        self._vai = vai
        self._jwt_secret = settings.resolved_jwt_secret

    # ------------------------------------------------------------------ clientes
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return await self._storage.get_client(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        await self._storage.put_client(client_info)

    # ------------------------------------------------------------------ authorize
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        auth_id = secrets.token_urlsafe(24)
        await self._storage.put_pending(
            auth_id,
            {
                "client_id": client.client_id,
                "redirect_uri": str(params.redirect_uri),
                "code_challenge": params.code_challenge,
                "scopes": params.scopes,
                "state": params.state,
                "resource": params.resource,
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
            },
        )
        return f"{str(self.base_url).rstrip('/')}/oauth/login?auth_id={auth_id}"

    async def has_pending(self, auth_id: str) -> bool:
        return await self._storage.get_pending(auth_id) is not None

    async def complete_authorization(self, auth_id: str, sid: str) -> str | None:
        """Cria o authorization code após login VAI bem-sucedido.

        Retorna a URL de redirect com `code` e `state`, ou None se a pendência
        não existir (ou já expirou).
        """
        pending = await self._storage.get_pending(auth_id)
        if pending is None:
            return None
        await self._storage.delete_pending(auth_id)

        code = AuthorizationCode(
            code=secrets.token_urlsafe(32),
            scopes=pending.get("scopes") or [],
            expires_at=time.time() + self._settings.auth_code_ttl,
            client_id=pending["client_id"],
            code_challenge=pending["code_challenge"],
            redirect_uri=pending["redirect_uri"],
            redirect_uri_provided_explicitly=pending["redirect_uri_provided_explicitly"],
            resource=pending.get("resource"),
            subject=sid,
        )
        await self._storage.put_auth_code(code)

        from urllib.parse import urlencode

        query = urlencode({"code": code.code, "state": pending.get("state") or ""})
        sep = "&" if "?" in pending["redirect_uri"] else "?"
        return f"{pending['redirect_uri']}{sep}{query}"

    # ------------------------------------------------------------- auth codes
    async def load_authorization_code(
        self, client: OAuthClientInformationFull, code: str
    ) -> AuthorizationCode | None:
        return await self._storage.get_auth_code(code)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, code: AuthorizationCode
    ) -> OAuthToken:
        if code.expires_at < time.time():
            raise TokenError(error="invalid_grant", error_description="authorization code expired")
        await self._storage.delete_auth_code(code.code)
        sid = code.subject
        if sid is None or await self._storage.get_session(sid) is None:
            raise TokenError(error="invalid_grant", error_description="session not found")
        return await self._issue_oauth_token(client, sid, code.scopes)

    # ------------------------------------------------------------- refresh
    async def load_refresh_token(
        self, client: OAuthClientInformationFull, token: str
    ) -> RefreshToken | None:
        return await self._storage.get_refresh_token(token)

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        sid = refresh_token.subject
        session = await self._storage.get_session(sid) if sid else None
        if session is None:
            raise TokenError(error="invalid_grant", error_description="session not found")
        # renova o token VAI (best effort) antes de emitir novos tokens MCP
        from .vai_client import VaiAuthError

        if session.get("vai_refresh_token"):
            try:
                tokens = await self._vai.refresh(session["vai_refresh_token"])
                session["vai_access_token"] = tokens["access_token"]
                if tokens.get("refresh_token"):
                    session["vai_refresh_token"] = tokens["refresh_token"]
                await self._storage.put_session(sid, session)
            except VaiAuthError as e:
                logger.warning("VAI refresh falhou: %s", e)

        # rotação: invalida o refresh antigo
        await self._storage.delete_refresh_token(refresh_token.token)
        return await self._issue_oauth_token(client, sid, scopes or refresh_token.scopes)

    # ------------------------------------------------------------- access
    async def load_access_token(self, token: str) -> AccessToken | None:
        try:
            claims = pyjwt.decode(
                token, self._jwt_secret, algorithms=[ALGORITHM], options={"require": ["exp"]}
            )
        except pyjwt.PyJWTError:
            return None
        sid = claims.get("sub")
        if not sid or await self._storage.get_session(sid) is None:
            return None
        scopes = (claims.get("scope") or "").split() if claims.get("scope") else []
        return AccessToken(
            token=token,
            client_id=claims.get("client_id"),
            scopes=scopes,
            expires_at=claims.get("exp"),
            subject=sid,
            claims=claims,
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            if token.subject:
                await self._storage.delete_session(token.subject)
        else:
            await self._storage.delete_refresh_token(token.token)
            if token.subject:
                await self._storage.delete_session(token.subject)

    # ------------------------------------------------------------- helpers
    async def _issue_oauth_token(
        self, client: OAuthClientInformationFull, sid: str, scopes: list[str]
    ) -> OAuthToken:
        now = int(time.time())
        access = self._sign_access_token(client.client_id, sid, scopes, now)
        refresh = RefreshToken(
            token=secrets.token_urlsafe(48),
            client_id=client.client_id,
            scopes=scopes,
            expires_at=now + self._settings.refresh_token_ttl,
            subject=sid,
        )
        await self._storage.put_refresh_token(refresh)
        scope_str = " ".join(scopes) if scopes else None
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self._settings.access_token_ttl,
            scope=scope_str,
            refresh_token=refresh.token,
        )

    def _sign_access_token(self, client_id: str | None, sid: str, scopes: list[str], now: int) -> str:
        claims: dict[str, Any] = {
            "iss": str(self.base_url),
            "sub": sid,
            "client_id": client_id,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + self._settings.access_token_ttl,
            "jti": uuid.uuid4().hex,
        }
        return pyjwt.encode(claims, self._jwt_secret, algorithm=ALGORITHM)
