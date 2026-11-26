"""Configuração do servidor via variáveis de ambiente (opcional .env)."""
from __future__ import annotations

import secrets
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- VAI API ---
    vai_api_url: str = ""
    """URL base da API do VAI (ex.: https://api.vaicrm.com.br). Obrigatória."""

    vai_openapi_url: str | None = None
    """URL exata do JSON do OpenAPI. Se vazio, tenta caminhos comuns do NestJS."""

    vai_openapi_file: str | None = None
    """Caminho local para um arquivo openapi.json (fallback offline)."""

    vai_access_token: str | None = None
    """Token VAI fixo (usado no modo stdio ou como fallback sem OAuth)."""

    vai_token_timeout: float = 30.0
    """Timeout (s) das chamadas à API do VAI."""

    vai_validate_output: bool = False
    """Valida responses contra o Swagger. Padrão False porque a API real diverge do spec."""

    # --- Servidor MCP ---
    host: str = "127.0.0.1"
    port: int = 8000
    mcp_path: str = "/mcp"
    transport: Literal["http", "stdio"] = "http"

    public_base_url: str | None = None
    """Base URL pública para metadata OAuth (usada por OpenAI/Claude).
    Se vazia, usa http://{host}:{port}."""

    # --- OAuth ---
    jwt_secret: str | None = None
    """Segredo HS256 para assinar os access tokens do MCP. Se vazio, gera um
    aleatório (tokens não sobrevivem a restart)."""

    access_token_ttl: int = 3600
    """TTL (s) do access token MCP."""

    refresh_token_ttl: int = 604800
    """TTL (s) do refresh token MCP (padrão 7 dias)."""

    auth_code_ttl: int = 600
    """TTL (s) do authorization code OAuth."""

    # --- Persistência de sessões (refresh tokens / clients) ---
    token_store: Literal["memory", "file"] = "memory"
    token_store_path: str | None = None
    """Caminho do JSON de persistência quando token_store=file."""

    instructions: str | None = None
    """Instruções opcionais expostas aos clients MCP."""

    debug: bool = False

    @property
    def resolved_public_base_url(self) -> str:
        if self.public_base_url:
            return self.public_base_url.rstrip("/")
        return f"http://{self.host}:{self.port}"

    @property
    def resolved_jwt_secret(self) -> str:
        if self.jwt_secret:
            return self.jwt_secret
        return secrets.token_hex(32)

    @property
    def resolved_api_url(self) -> str:
        if not self.vai_api_url:
            raise RuntimeError(
                "VAI_API_URL não configurada. Defina a URL base da API do VAI "
                "(ex.: export VAI_API_URL=https://api.vaicrm.com.br)."
            )
        return self.vai_api_url.rstrip("/")
