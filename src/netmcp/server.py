"""Entry point for the standalone network-mcp server."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import register

INSTRUCTIONS = """\
Token-efficient Linux network diagnostics. Tools return compact JSON, prefer
native JSON flags (ip -j, mtr --json, nmcli -t), and enforce hard size limits.

Use the cheap tools first: get_network_status -> get_network_interfaces ->
list_listening_ports / find_port_owner, then escalate to diagnose_host_
connectivity, port_scan, tls_cert_info, dns_query as needed.

Mutating tools (nm_connection_up/down, nm_wifi_connect, capture_packets) are
disabled unless SYSCONTROL_ALLOW_ACTIONS=1 is set in the server environment.
"""


def build_server() -> FastMCP:
    mcp = FastMCP("network-mcp", instructions=INSTRUCTIONS)
    register(mcp)
    return mcp


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
