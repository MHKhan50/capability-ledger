"""capability-ledger as an MCP server, so other agents and MCP clients can use its tools.

    python -m capledger.mcp_server

Tools are read from capability-ledger's own commands (capledger.cli); commands that serve,
send, publish or delete are not offered. See agent_mcp.py.
"""

from __future__ import annotations

from .agent_mcp import serve, tools_for

ENTRIES = ["capledger.cli:main"]
NAME = "capability-ledger"
VERSION = "0.3.0"


def main() -> None:
    serve(NAME, VERSION, ENTRIES[0], tools_for(ENTRIES))


if __name__ == "__main__":
    main()
