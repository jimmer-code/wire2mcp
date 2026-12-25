from __future__ import annotations

import re
from typing import Any

from wire2mcp.ir import GraphqlOperation, GraphqlOpType

_OP_HEADER_RE = re.compile(
    r"^\s*(query|mutation|subscription)\b(?:\s+([_A-Za-z][_0-9A-Za-z]*))?"
)
_COMMENT_OR_WS_RE = re.compile(r"^(?:\s|#[^\n]*(?:\n|$))*")


def _strip_leading_trivia(query: str) -> str:
    return _COMMENT_OR_WS_RE.sub("", query, count=1)


def parse_graphql_request(json_value: Any) -> GraphqlOperation | None:
    """Detect and parse a GraphQL POST JSON envelope `{query, operationName?, variables?}`."""

    if not isinstance(json_value, dict):
        return None
    query = json_value.get("query")
    if not isinstance(query, str) or not query.strip():
        return None

    normalized = _strip_leading_trivia(query)
    match = _OP_HEADER_RE.match(normalized)
    if match:
        op_type_raw = match.group(1)
        header_name = match.group(2)
    else:
        op_type_raw = "query"
        header_name = None
    op_type: GraphqlOpType
    if op_type_raw == "mutation":
        op_type = "mutation"
    elif op_type_raw == "subscription":
        op_type = "subscription"
    else:
        op_type = "query"

    op_name_field = json_value.get("operationName")
    operation_name: str | None
    if isinstance(op_name_field, str) and op_name_field.strip():
        operation_name = op_name_field.strip()
    else:
        operation_name = header_name

    variables_raw = json_value.get("variables")
    variables = variables_raw if isinstance(variables_raw, dict) else {}

    return GraphqlOperation(
        operation_name=operation_name,
        operation_type=op_type,
        query=query,
        variables=dict(variables),
    )

