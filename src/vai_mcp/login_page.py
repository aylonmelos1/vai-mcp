"""Página de login (email/senha do VAI) para o fluxo OAuth."""
from __future__ import annotations

from html import escape

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse

from .oauth import VaiOAuthProvider
from .vai_client import TokenService, VaiAuthError

PAGE = """<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Entrar no VAI</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         background: #f4f5f7; color: #1a1a1a; display: flex; min-height: 100vh;
         align-items: center; justify-content: center; margin: 0; }}
  .card {{ background: #fff; padding: 2rem; border-radius: 12px; width: 320px;
          box-shadow: 0 8px 30px rgba(0,0,0,.12); }}
  h1 {{ font-size: 1.25rem; margin: 0 0 .25rem; }}
  p {{ color: #666; margin: 0 0 1.25rem; font-size: .9rem; }}
  label {{ font-size: .85rem; font-weight: 600; display: block; margin: .75rem 0 .25rem; }}
  input {{ width: 100%; box-sizing: border-box; padding: .6rem .7rem;
          border: 1px solid #ccc; border-radius: 8px; font-size: 1rem; }}
  button {{ width: 100%; margin-top: 1.25rem; padding: .7rem; font-size: 1rem;
           border: 0; border-radius: 8px; background: #f97316; color: #fff;
           cursor: pointer; font-weight: 600; }}
  button:hover {{ background: #ea580c; }}
  .err {{ background: #fee2e2; color: #b91c1c; padding: .6rem .8rem; border-radius: 8px;
         font-size: .85rem; margin-bottom: .75rem; }}
  .foot {{ margin-top: 1rem; font-size: .75rem; color: #999; }}
</style>
</head>
<body>
  <form class="card" method="post" action="/oauth/login">
    <h1>VAI &middot; Conectar</h1>
    <p>Use suas credenciais do VAI para autorizar o acesso.</p>
    {error}
    <input type="hidden" name="auth_id" value="{auth_id}">
    <label for="email">E-mail</label>
    <input type="email" id="email" name="email" autocomplete="username" required autofocus>
    <label for="password">Senha</label>
    <input type="password" id="password" name="password" autocomplete="current-password" required>
    <button type="submit">Entrar e autorizar</button>
    <div class="foot">Suas credenciais são enviadas apenas à API do VAI e nunca são armazenadas.</div>
  </form>
</body>
</html>
"""


class LoginHandler:
    def __init__(self, provider: VaiOAuthProvider, tokens: TokenService):
        self.provider = provider
        self.tokens = tokens

    def _render(self, auth_id: str, error: str | None = None) -> HTMLResponse:
        err = f'<div class="err">{escape(error)}</div>' if error else ""
        return HTMLResponse(PAGE.format(auth_id=escape(auth_id), error=err))

    async def get(self, request: Request):
        auth_id = request.query_params.get("auth_id") or ""
        if not auth_id or not await self.provider.has_pending(auth_id):
            return HTMLResponse("<h1>Requisição de autorização inválida ou expirada.</h1>", status_code=400)
        return self._render(auth_id)

    async def post(self, request: Request):
        form = await request.form()
        auth_id = form.get("auth_id", "")
        email = form.get("email", "")
        password = form.get("password", "")

        if not auth_id or not await self.provider.has_pending(auth_id):
            return HTMLResponse("<h1>Requisição de autorização inválida ou expirada.</h1>", status_code=400)
        if not email or not password:
            return self._render(auth_id, "Informe e-mail e senha.")

        try:
            sid = await self.tokens.create_session(str(email), str(password))
        except VaiAuthError as e:
            return self._render(auth_id, str(e))

        redirect = await self.provider.complete_authorization(auth_id, sid)
        if not redirect:
            return HTMLResponse("<h1>Requisição de autorização inválida ou expirada.</h1>", status_code=400)
        return RedirectResponse(url=redirect, status_code=302)
