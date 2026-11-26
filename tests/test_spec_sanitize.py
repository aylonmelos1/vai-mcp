import json
from pathlib import Path

import httpx

from vai_mcp.spec import (
    _extract_embedded_swagger_doc,
    audit_spec,
    sanitize_spec,
)


def test_repairs_missing_and_misdeclared_path_parameters():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "x", "version": "1"},
        "paths": {
            "/channels/type/{type}": {
                "get": {
                    "operationId": "ChannelsController_findByType",
                    "parameters": [
                        {"name": "type", "in": "query", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/chats/{chatId}/messages/{messageId}/reactions": {
                "get": {
                    "operationId": "MessageReactionsController_getReactions",
                    "parameters": [
                        {"name": "messageId", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
        "components": {"schemas": {}},
    }
    out = sanitize_spec(spec, "https://api.vaicrm.com.br")
    p1 = out["paths"]["/channels/type/{type}"]["get"]["parameters"]
    assert p1[0]["in"] == "path"
    p2 = out["paths"]["/chats/{chatId}/messages/{messageId}/reactions"]["get"]["parameters"]
    assert {p["name"] for p in p2 if p["in"] == "path"} == {"chatId", "messageId"}
    assert audit_spec(out)["missing_path_parameters"] == []


def test_repairs_nested_array_without_items_and_empty_query_schema():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "x", "version": "1"},
        "paths": {
            "/tags": {
                "get": {
                    "parameters": [{"name": "color", "in": "query", "required": False, "schema": {}}],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
        "components": {
            "schemas": {
                "Template": {
                    "type": "object",
                    "properties": {"components": {"type": "array"}},
                }
            }
        },
    }
    out = sanitize_spec(spec, "https://api.vaicrm.com.br")
    assert out["components"]["schemas"]["Template"]["properties"]["components"]["items"] == {}
    assert out["paths"]["/tags"]["get"]["parameters"][0]["schema"] == {"type": "string"}


def test_does_not_relax_request_or_response_components():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "x", "version": "1"},
        "paths": {
            "/messages": {
                "post": {
                    "requestBody": {
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Message"}}}
                    },
                    "responses": {
                        "200": {
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Message"}}}
                        }
                    },
                }
            }
        },
        "components": {
            "schemas": {
                "Message": {
                    "type": "object",
                    "required": ["status"],
                    "properties": {"status": {"type": "string", "enum": ["sent", "read"]}},
                }
            }
        },
    }
    out = sanitize_spec(spec, "https://api.vaicrm.com.br")
    msg = out["components"]["schemas"]["Message"]
    assert msg["required"] == ["status"]
    assert msg["properties"]["status"]["enum"] == ["sent", "read"]


def test_extracts_swagger_doc_from_docs_html():
    html = '''<script>let options = {"swaggerDoc": {"openapi":"3.0.0","paths":{},"info":{"title":"VAI","version":"1"}}, "customOptions": {}};</script>'''
    out = _extract_embedded_swagger_doc(html)
    assert out["openapi"] == "3.0.0"
    assert out["info"]["title"] == "VAI"


def test_source_swagger_regressions_if_fixture_is_present():
    """Optional regression test when a real Swagger snapshot is copied into fixtures."""
    fixture = Path(__file__).parent / "fixtures" / "openapi_real.json"
    if not fixture.exists():
        return
    spec = json.loads(fixture.read_text(encoding="utf-8"))
    out = sanitize_spec(spec, "https://api.vaicrm.com.br")
    report = audit_spec(out)
    assert report["operations"] >= 400
    assert report["arrays_missing_items"] == 0
    assert report["missing_path_parameters"] == []
    assert report["duplicate_operation_ids"] == []
