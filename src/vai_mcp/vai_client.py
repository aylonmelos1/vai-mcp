"""Cliente HTTP da API VAI + gestão de sessões (login/refresh) por usuário."""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from typing import Any

import httpx
import jwt as pyjwt

from .config import Settings

logger = logging.getLogger("vai_mcp.vai_client")


def _decode_exp(token: str) -> int | None:
    """Extrai `exp` de um JWT sem verificar assinatura."""
    try:
        payload = pyjwt.decode(token, options={"verify_signature": False})
        return int(payload["exp"]) if "exp" in payload else None
    except Exception:  # noqa: BLE001
        return None


class VaiClient:
    """HTTP client sem auth (usado para login/refresh, fora do fluxo de tool)."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._client = httpx.AsyncClient(
            base_url=settings.resolved_api_url,
            timeout=settings.vai_token_timeout,
            follow_redirects=True,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def login(self, email: str, password: str) -> dict[str, Any]:
        """Autentica no VAI e retorna {access_token, refresh_token?, ...}."""
        resp = await self._client.post(
            "/auth/login", json={"email": email, "password": password}
        )
        if resp.status_code >= 400:
            detail = ""
            try:
                detail = str(resp.json())
            except Exception:  # noqa: BLE001
                detail = resp.text
            raise VaiAuthError(f"Falha no login VAI ({resp.status_code}): {detail}")
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        access = data.get("access_token") or data.get("accessToken")
        if not access:
            raise VaiAuthError("Login VAI não retornou access_token.")
        refresh = (
            data.get("refresh_token")
            or data.get("refreshToken")
            or _cookie_value(resp, "refresh")
        )
        return {"access_token": access, "refresh_token": refresh}

    async def refresh(self, refresh_token: str) -> dict[str, Any]:
        """Troca refresh token por um novo access token no VAI."""
        resp = await self._client.post(
            "/auth/refresh", json={"refreshToken": refresh_token}
        )
        if resp.status_code >= 400:
            raise VaiAuthError(f"Falha ao renovar token VAI ({resp.status_code}).")
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        access = data.get("access_token") or data.get("accessToken")
        if not access:
            raise VaiAuthError("Renovação VAI não retornou access_token.")
        refresh = data.get("refresh_token") or data.get("refreshToken")
        return {"access_token": access, "refresh_token": refresh}


class TokenService:
    """Mantém sessões VAI por sid e entrega tokens válidos (com refresh proativo)."""

    def __init__(self, settings: Settings, storage, vai: VaiClient):
        self.settings = settings
        self.storage = storage
        self.vai = vai
        self._refresh_locks: dict[str, asyncio.Lock] = {}

    async def create_session(self, email: str, password: str) -> str:
        tokens = await self.vai.login(email, password)
        return await self.store_session(tokens, email)

    async def store_session(self, tokens: dict[str, Any], email: str | None) -> str:
        sid = uuid.uuid4().hex
        access = tokens["access_token"]
        session = {
            "sid": sid,
            "email": email,
            "vai_access_token": access,
            "vai_refresh_token": tokens.get("refresh_token"),
            "vai_expires_at": _decode_exp(access),
            "created_at": int(time.time()),
        }
        await self.storage.put_session(sid, session)
        return sid

    async def get_vai_token(self, sid: str | None) -> str | None:
        """Devolve o access token VAI da sessão, renovando se necessário."""
        if not sid:
            return None
        session = await self.storage.get_session(sid)
        if not session:
            return None
        token = session.get("vai_access_token")
        if not token:
            return None
        if self._needs_refresh(session):
            try:
                token = await self.refresh_session(sid)
            except VaiAuthError:
                # se não dá pra renovar, devolve o token atual; a API responde 401
                return session.get("vai_access_token")
        return token

    def _needs_refresh(self, session: dict[str, Any]) -> bool:
        exp = session.get("vai_expires_at")
        if exp is None:
            return False  # sem info de exp, não tentamos renovar proativamente
        return (exp - int(time.time())) < 60

    async def refresh_session(self, sid: str) -> str:
        """Renova o access token VAI de uma sessão (com lock por sid)."""
        lock = self._refresh_locks.setdefault(sid, asyncio.Lock())
        async with lock:
            session = await self.storage.get_session(sid)
            if not session:
                raise VaiAuthError("Sessão não encontrada.")
            # outro worker pode ter renovado enquanto esperávamos o lock
            if not self._needs_refresh(session):
                return session["vai_access_token"]
            rt = session.get("vai_refresh_token")
            if not rt:
                raise VaiAuthError("Sessão sem refresh token; reautorize.")
            tokens = await self.vai.refresh(rt)
            session["vai_access_token"] = tokens["access_token"]
            if tokens.get("refresh_token"):
                session["vai_refresh_token"] = tokens["refresh_token"]
            session["vai_expires_at"] = _decode_exp(tokens["access_token"])
            await self.storage.put_session(sid, session)
            return tokens["access_token"]


def _cookie_value(resp: httpx.Response, fragment: str) -> str | None:
    for cookie in resp.cookies.jar:
        if fragment.lower() in cookie.name.lower():
            return cookie.value
    return None


class VaiAuthError(RuntimeError):
    """Erro de autenticação contra a API VAI."""
