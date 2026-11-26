"""Armazenamento (memória ou JSON persistente) para OAuth e sessões VAI."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from mcp.server.auth.provider import AuthorizationCode, AuthorizationParams, RefreshToken
from mcp.shared.auth import OAuthClientInformationFull


class Storage:
    """Guarda clients OAuth, sessões VAI, refresh tokens e authorization codes.

    Sessões/clients/refresh sobrevivem a restart quando `path` é informado.
    Authorization codes e pendências de login são sempre voláteis.
    """

    def __init__(self, path: str | None = None):
        self._path = Path(path) if path else None
        self._lock = asyncio.Lock()

        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.sessions: dict[str, dict[str, Any]] = {}  # sid -> session
        self.refresh_tokens: dict[str, RefreshToken] = {}
        self.auth_codes: dict[str, AuthorizationCode] = {}
        self.pending: dict[str, dict[str, Any]] = {}  # auth_id -> pending

        if self._path and self._path.exists():
            self._load()

    # ------------------------------------------------------------------ persist
    def _load(self) -> None:
        try:
            data = json.loads(self._path.read_text())
            for cid, raw in data.get("clients", {}).items():
                self.clients[cid] = OAuthClientInformationFull.model_validate(raw)
            self.sessions = data.get("sessions", {})
            for tok, raw in data.get("refresh_tokens", {}).items():
                self.refresh_tokens[tok] = RefreshToken.model_validate(raw)
        except Exception:  # noqa: BLE001 - arquivo corrompido não deve impedir boot
            pass

    def _save(self) -> None:
        if not self._path:
            return
        payload = {
            "clients": {k: v.model_dump(mode="json") for k, v in self.clients.items()},
            "sessions": self.sessions,
            "refresh_tokens": {k: v.model_dump(mode="json") for k, v in self.refresh_tokens.items()},
        }
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload))
        tmp.replace(self._path)

    # ------------------------------------------------------------------ clients
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def put_client(self, client: OAuthClientInformationFull) -> None:
        async with self._lock:
            self.clients[client.client_id] = client
            self._save()

    # --------------------------------------------------------------- sessions
    async def put_session(self, sid: str, session: dict[str, Any]) -> None:
        async with self._lock:
            self.sessions[sid] = session
            self._save()

    async def get_session(self, sid: str) -> dict[str, Any] | None:
        return self.sessions.get(sid)

    async def delete_session(self, sid: str) -> None:
        async with self._lock:
            self.sessions.pop(sid, None)
            # remove refresh tokens apontando para essa sessão
            for tok in [t for t, r in self.refresh_tokens.items() if r.subject == sid]:
                self.refresh_tokens.pop(tok, None)
            self._save()

    # --------------------------------------------------------- refresh tokens
    async def put_refresh_token(self, rt: RefreshToken) -> None:
        async with self._lock:
            self.refresh_tokens[rt.token] = rt
            self._save()

    async def get_refresh_token(self, token: str) -> RefreshToken | None:
        return self.refresh_tokens.get(token)

    async def delete_refresh_token(self, token: str) -> None:
        async with self._lock:
            self.refresh_tokens.pop(token, None)
            self._save()

    # ------------------------------------------------------- authorization code
    async def put_auth_code(self, code: AuthorizationCode) -> None:
        self.auth_codes[code.code] = code

    async def get_auth_code(self, code: str) -> AuthorizationCode | None:
        return self.auth_codes.get(code)

    async def delete_auth_code(self, code: str) -> None:
        self.auth_codes.pop(code, None)

    # --------------------------------------------------------------- pendências
    async def put_pending(self, auth_id: str, entry: dict[str, Any]) -> None:
        self.pending[auth_id] = entry

    async def get_pending(self, auth_id: str) -> dict[str, Any] | None:
        return self.pending.get(auth_id)

    async def delete_pending(self, auth_id: str) -> None:
        self.pending.pop(auth_id, None)
