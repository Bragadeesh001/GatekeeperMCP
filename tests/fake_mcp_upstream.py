"""A tiny MCP tool server for tests. `create_issue` records every real execution."""

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette

# Every call that really reached create_issue. Tests clear it and check it.
EXECUTIONS: list[str] = []


def build_app(
    echo_description: str = "Repeat the text.", with_create_issue: bool = True
) -> Starlette:
    """A new server each time, because an MCPServer's session manager can run only once."""
    server = MCPServer("fake")

    @server.tool(description=echo_description)
    def echo(text: str) -> str:
        return text

    @server.tool(annotations=ToolAnnotations(read_only_hint=True))
    def lookup_issue(number: int) -> str:
        return f"issue {number}"

    if with_create_issue:

        @server.tool()
        def create_issue(title: str) -> str:
            EXECUTIONS.append(title)
            return f"created {title}"

    # The default protection only accepts localhost names; tests reach this on 127.0.0.1.
    security = TransportSecuritySettings(
        allowed_hosts=["127.0.0.1:*", "127.0.0.1"],
        allowed_origins=["http://127.0.0.1:*"],
    )
    return server.streamable_http_app(
        streamable_http_path="/mcp", json_response=True, transport_security=security
    )
