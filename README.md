# VAI MCP

Servidor **MCP** que espelha a API REST do **VAI (Vai da Venda)** como *tools*, com **OAuth 2.1 (PKCE)** — pronto para conectar em **OpenAI** e **Claude** como um *remote MCP server*.

Cada endpoint da API vira uma tool. A autenticação do usuário é feita **uma vez** via OAuth (login com as credenciais do VAI); a partir daí o token VAI é injetado automaticamente em todas as chamadas.

## Política de risco e autorização (v0.2.0)

Tools que alteram dados, configurações ou estado recebem classificação de alto risco e instruções para pedir uma autorização afirmativa específica antes de cada execução. Isso inclui envio de mensagens, campanhas, operações em lote, exclusões, cancelamentos, mudanças de status, permissões, integrações e alterações financeiras. Leituras sensíveis também recebem aviso e exigem autorização; tools que possam expor senhas, chaves ou tokens são sinalizadas para não serem chamadas nem exibidas.

Antes de pedir autorização para mensagens ou campanhas, o assistente deve mostrar conteúdo final, destinatário, canal, público/filtro, quantidade e agendamento, conforme aplicável. Consentimento antigo, a solicitação inicial, silêncio ou mudanças nos parâmetros não autorizam a execução.

O servidor classifica e descreve essas tools para os clientes MCP. A confirmação visível também depende dos controles de permissão e da interface do cliente MCP; administradores devem configurar ações de escrita como “perguntar antes de escrever” e revisar a lista atualizada de tools antes de publicar alterações.

---

## Como funciona

```
┌──────────┐  OAuth 2.1 (PKCE)   ┌──────────────────────────┐   JWT Bearer   ┌───────────┐
│ OpenAI / │ ───────────────────▶ │  VAI MCP (AS + RS)      │ ─────────────▶ │ VAI API   │
│ Claude   │ ◀─────────────────── │  /authorize  /token     │ ◀───────────── │ /auth/*   │
└──────────┘    access_token     │  /mcp  (tools)          │                │ /contacts │
                                  └──────────────────────────┘                │ /chats …  │
                                           │                                   └───────────┘
                                           └─ delega login a POST /auth/login
```

- **Authorization Server** embutido (`/authorize`, `/token`, `/register`, `/.well-known/oauth-authorization-server`).
- **Resource Server** (`/mcp`) protegido por Bearer token, com metadata RFC 9728 em `/.well-known/oauth-protected-resource[/mcp]`.
- As tools são **geradas automaticamente** a partir do OpenAPI do VAI (espelho completo da API).

## Stack e princípios (OpenAI)

- Python 3.11+, [`fastmcp`](https://gofastmcp.com) 3.4.7.
- Transportes: **Streamable HTTP** (para OAuth remoto) e **stdio** (uso local).
- Segue os princípios de MCP da OpenAI: tools pequenas e bem descritas (usam o `summary`/`description` do spec), input tipado via JSON Schema, erros devolvidos como resultado (não crash), e nomes legíveis (`ContactsController_findAll` → `contacts_find_all`).

---

## Instalação

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
cp .env.example .env   # edite com a URL da sua API VAI
```

## Configuração (variáveis de ambiente)

| Variável | Obrigatória | Descrição |
|---|---|---|
| `VAI_API_URL` | ✅ | URL base da API VAI (ex.: `https://api.vaicrm.com.br`). |
| `VAI_OPENAPI_URL` | — | URL do OpenAPI em JSON **ou** da Swagger UI `/docs`. Se vazia, tenta caminhos comuns automaticamente. |
| `VAI_OPENAPI_FILE` | — | Caminho de um `openapi.json` local (fallback offline). |
| `VAI_ACCESS_TOKEN` | — | Token VAI fixo (modo `stdio` ou fallback sem OAuth). |
| `VAI_VALIDATE_OUTPUT` | — | `false` (recomendado). Desliga validação rígida de **responses** contra o Swagger; inputs continuam tipados/validados. |
| `HOST` / `PORT` | — | Bind do servidor HTTP (padrão `127.0.0.1:8000`). |
| `MCP_PATH` | — | Caminho do endpoint MCP (padrão `/mcp`). |
| `TRANSPORT` | — | `http` (Streamable HTTP + OAuth) ou `stdio`. |
| `PUBLIC_BASE_URL` | ⚠️ | Base URL pública p/ metadata OAuth. **Obrigatória atrás de proxy/HTTPS** (ex.: `https://mcp.minhaempresa.com.br`). |
| `JWT_SECRET` | ⚠️ | Segredo HS256 (≥32 bytes). Se vazio, é gerado aleatório (tokens não sobrevivem a restart). |
| `ACCESS_TOKEN_TTL` / `REFRESH_TOKEN_TTL` | — | TTL dos tokens MCP (padrão 1h / 7d). |
| `TOKEN_STORE` / `TOKEN_STORE_PATH` | — | `memory` ou `file` (persiste clients + refresh tokens em JSON). |

## Rodando

```bash
# Modo HTTP (OAuth) — para OpenAI/Claude remoto
.venv/bin/vai-mcp --transport http --host 0.0.0.0 --port 8000

# Modo local (stdio) — Claude Code / Claude Desktop, com token fixo
VAI_ACCESS_TOKEN=eyJ... .venv/bin/vai-mcp --transport stdio
```

Endpoints expostos no modo HTTP:

- MCP: `http://host:port/mcp`
- Metadata OAuth: `/.well-known/oauth-authorization-server`
- Resource protegido: `/.well-known/oauth-protected-resource/mcp`
- Login: `/oauth/login`
- Health: `/healthz`

### Atrás de um reverse proxy (HTTPS)

OpenAI/Claude só se conectam a servidores **públicos via HTTPS**. Use nginx/caddy/Cloudflare Tunnel apontando para `host:port` e defina:

```
PUBLIC_BASE_URL=https://seu-dominio.com.br
```

## Conectando no Claude Code / Claude Desktop

Adicione o servidor remoto (o client faz o OAuth automaticamente):

```bash
claude mcp add --transport http vai-crm https://seu-dominio.com.br/mcp
```

No **Claude Desktop**, adicione em `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "vai-crm": {
      "type": "http",
      "url": "https://seu-dominio.com.br/mcp"
    }
  }
}
```

No **OpenAI** (ChatGPT / Agents SDK), aponte para a URL do servidor MCP — o client descobre a metadata OAuth em `/.well-known/oauth-protected-resource/mcp` e inicia o fluxo.

Na primeira conexão, o usuário é redirecionado para a página `/oauth/login`, entra com as credenciais do VAI e autoriza. As sessões são renovadas automaticamente via `refresh_token`.

## Fluxo OAuth (resumo)

1. Client descobre `/.well-known/oauth-protected-resource/mcp` → authorization server.
2. **Dynamic Client Registration** (`/register`, RFC 7591).
3. `/authorize` (code + PKCE) → redireciona para `/oauth/login`.
4. Login delega a `POST /auth/login` do VAI; emite `code`.
5. `/token` troca o code por `access_token` + `refresh_token`.
6. `/mcp` usa o Bearer token (cujo `sub` referencia a sessão VAI) e injeta o token VAI nas chamadas.

## Testes

```bash
PYTHONPATH=.:src .venv/bin/python tests/smoke_test.py
```

Sobe um mock da API VAI + o servidor MCP e valida o fluxo OAuth completo (metadata, DCR, authorize, login, token, refresh, 401 sem token e chamadas de tools).

## Limitações / próximos passos

- Login OAuth **não cobre contas com MFA obrigatório** (use `VAI_ACCESS_TOKEN` no modo stdio nesse caso).
- A localização do `refresh_token` na resposta do `/auth/login` do VAI é detectada por heurística (`refresh_token` no corpo ou cookie). Ajuste `VaiClient.login` se o seu backend divergir.
- O token VAI é renovado de forma proativa (~60s antes de expirar) e no grant de refresh do OAuth.

## Estrutura

```
src/vai_mcp/
  __main__.py     # CLI (--transport http|stdio)
  server.py       # monta FastMCP + OAuth + client
  oauth.py        # OAuthProvider (AS + RS)
  login_page.py   # página de login OAuth
  vai_client.py   # client HTTP VAI + gestão de sessões/refresh
  auth_inject.py  # injeta o token VAI por request (contextvar)
  spec.py         # carrega/sanitiza o OpenAPI + nomes de tools
  storage.py      # persistência (memória/JSON) de sessões e clients
  config.py       # settings (pydantic-settings)
```

## Compatibilidade com o OpenAPI real do VAI

A API real do VAI apresenta divergências em relação ao Swagger em vários pontos: campos
`null`, enums adicionais, listas documentadas como array que são devolvidas como objetos
paginados e metadados de paginação opcionais. Por isso, a v0.1.3 usa
`validate_output=False` no `OpenAPIProvider` do FastMCP.

Isso **não desabilita a validação de entrada**: parâmetros, path params e request bodies
continuam sendo derivados do Swagger. Apenas a validação do JSON de resposta é
permissiva, evitando que uma resposta HTTP válida do VAI seja rejeitada pelo MCP.

O sanitizador também:

- corrige placeholders de rota ausentes ou declarados como query params;
- corrige schemas `array` sem `items`;
- tipa os query params vazios atualmente existentes no Swagger;
- força a URL configurada em `VAI_API_URL` como servidor primário;
- aceita tanto JSON OpenAPI quanto a página Swagger UI `/docs` com `swaggerDoc` embutido.

Para auditoria temporária do contrato, defina `VAI_VALIDATE_OUTPUT=true`. Em produção,
mantenha `false` enquanto Swagger e payload real não estiverem 100% alinhados.
