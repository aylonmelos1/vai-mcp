"""Mock mínimo da API VAI para testes (login/refresh/contacts/chats)."""
from __future__ import annotations

import time

import jwt as pyjwt
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

SECRET = "mock-secret"


def _token(email: str, ttl: int = 3600) -> str:
    return pyjwt.encode(
        {"sub": email, "email": email, "exp": int(time.time()) + ttl},
        SECRET,
        algorithm="HS256",
    )


async def login(request: Request):
    body = await request.json()
    email = body.get("email")
    if not email or not body.get("password"):
        return JSONResponse({"message": "invalid"}, status_code=401)
    return JSONResponse(
        {"access_token": _token(email), "refresh_token": _token(email, 86400)}
    )


async def refresh(request: Request):
    return JSONResponse({"access_token": _token("refreshed")})


async def contacts(request: Request):
    auth = request.headers.get("authorization", "")
    return JSONResponse(
        {
            "auth": auth,
            "query": dict(request.query_params),
            "data": [{"id": "c1", "name": "João Silva", "channel": "whatsapp"}],
        }
    )


async def contact_one(request: Request):
    return JSONResponse({"id": request.path_params["id"], "name": "Contato"})


async def chats(request: Request):
    return JSONResponse({"data": [{"id": "ch1", "status": "open"}]})


async def send_message(request: Request):
    body = await request.json()
    return JSONResponse(
        {"id": "m1", "content": body.get("content"), "chatId": request.path_params["id"]},
        status_code=201,
    )


routes = [
    Route("/auth/login", login, methods=["POST"]),
    Route("/auth/refresh", refresh, methods=["POST"]),
    Route("/contacts", contacts, methods=["GET"]),
    Route("/contacts/{id}", contact_one, methods=["GET"]),
    Route("/chats", chats, methods=["GET"]),
    Route("/chats/{id}/messages", send_message, methods=["POST"]),
]

app = Starlette(routes=routes)
