"""Teste de ponta a ponta: mock VAI + MCP com OAuth 2.1 (PKCE) + tools."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import secrets
import threading
import time

import httpx
import uvicorn

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from tests.mock_vai import app as mock_vai_app

VAI_PORT = 9999
MCP_PORT = 8001
REDIRECT_URI = "http://127.0.0.1:8080/callback"
MCP_BASE = f"http://127.0.0.1:{MCP_PORT}"


def _run_server(app, port):
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    server.run()


def _wait(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            httpx.get(url, timeout=1.0)
            return
        except Exception:  # noqa: BLE001
            time.sleep(0.2)
    raise RuntimeError(f"Servidor em {url} não subiu.")


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return verifier, challenge


def main() -> int:
    os.environ["VAI_API_URL"] = f"http://127.0.0.1:{VAI_PORT}"
    os.environ["VAI_OPENAPI_FILE"] = "tests/fixtures/openapi.json"
    os.environ["HOST"] = "127.0.0.1"
    os.environ["PORT"] = str(MCP_PORT)
    os.environ["JWT_SECRET"] = "test-secret-please-change"
    os.environ["TOKEN_STORE"] = "memory"

    from vai_mcp.config import Settings
    from vai_mcp.server import App

    # importação tardia para pegar env já definido
    threading.Thread(target=_run_server, args=(mock_vai_app, VAI_PORT), daemon=True).start()
    _wait(f"http://127.0.0.1:{VAI_PORT}/contacts")

    settings = Settings()
    app = App(settings)
    mcp = asyncio.run(app.build())
    http_app = mcp.http_app(transport="streamable-http", json_response=True)

    threading.Thread(target=_run_server, args=(http_app, MCP_PORT), daemon=True).start()
    _wait(f"{MCP_BASE}/healthz")

    return asyncio.run(_flow(mcp))


async def _flow(mcp) -> int:
    async with httpx.AsyncClient(base_url=MCP_BASE, follow_redirects=False) as c:
        # 1. metadata
        r = await c.get("/.well-known/oauth-protected-resource/mcp")
        assert r.status_code == 200, r.text
        print("protected-resource OK:", r.json().get("resource"))

        r = await c.get("/.well-known/oauth-authorization-server")
        assert r.status_code == 200, r.text
        md = r.json()
        assert md.get("registration_endpoint")
        print("authorization-server OK:", md.get("authorization_endpoint"))

        # 2. DCR
        r = await c.post(
            md["registration_endpoint"],
            json={
                "client_name": "smoke-test",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert r.status_code == 201, r.text
        reg = r.json()
        client_id = reg["client_id"]
        client_secret = reg["client_secret"]
        print("DCR OK:", client_id)

        # 3. PKCE + authorize -> login page
        verifier, challenge = _pkce()
        r = await c.get(
            "/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st-123",
            },
        )
        assert r.status_code == 302, r.text
        login_url = r.headers["location"]
        assert "/oauth/login?auth_id=" in login_url
        print("authorize ->", login_url)

        # 4. login
        r = await c.post(
            "/oauth/login",
            data={"auth_id": login_url.split("auth_id=")[1], "email": "joao@vai.com", "password": "x"},
        )
        assert r.status_code == 302, r.text
        callback = r.headers["location"]
        assert callback.startswith(REDIRECT_URI)
        code = callback.split("code=")[1].split("&")[0]
        print("login -> code obtido")

        # 5. token
        r = await c.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        assert r.status_code == 200, r.text
        tokens = r.json()
        access = tokens["access_token"]
        refresh = tokens.get("refresh_token")
        assert refresh
        print("token OK, expires_in:", tokens.get("expires_in"))

        # 5b. refresh token grant
        r = await c.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        assert r.status_code == 200, r.text
        access = r.json()["access_token"]
        print("refresh grant OK")

        # 5c. MCP sem token deve falhar
        r = await c.post(
            "/mcp",
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert r.status_code in (401, 403), r.status_code
        print("sem token ->", r.status_code)

        # 6. MCP com o access token
        headers = {"Authorization": f"Bearer {access}"}
        async with streamablehttp_client(MCP_BASE + "/mcp", headers=headers) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = [t.name for t in tools.tools]
                print("tools:", names)
                assert "contacts_find_all" in names
                assert "contacts_find_one" in names
                assert "auth_controller_login" in names or any("login" in n for n in names)

                result = await session.call_tool(
                    "contacts_find_all", {"channel": "whatsapp", "page": 1}
                )
                print("contacts_find_all result:", result.content)
                assert "Bearer " in str(result.content)  # header VAI propagado

                result = await session.call_tool("contacts_find_one", {"id": "c1"})
                print("contacts_find_one result:", result.content)

    print("\nSMOKE TEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
