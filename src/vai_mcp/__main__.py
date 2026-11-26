"""Ponto de entrada CLI."""
from __future__ import annotations

import argparse
import asyncio
import logging

from .config import Settings
from .server import App


def main() -> None:
    parser = argparse.ArgumentParser(prog="vai-mcp", description="MCP server do VAI")
    parser.add_argument(
        "--transport", choices=["http", "stdio"], default=None,
        help="Transporte (padrão: VAI_TRANSPORT ou http)",
    )
    parser.add_argument("--host", default=None, help="Host (padrão: HOST env ou 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Porta (padrão: PORT env ou 8000)")
    parser.add_argument("--debug", action="store_true", help="Logs de debug")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    settings = Settings()
    if args.debug:
        settings.debug = True
    if args.transport:
        settings.transport = args.transport
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port

    app = App(settings)
    mcp = asyncio.run(app.build())

    if settings.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        app.log_banner()
        mcp.run(transport="http", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
