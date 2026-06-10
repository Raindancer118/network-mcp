"""Unit tests for network-mcp — pure parsers & helpers, no live system needed."""

from __future__ import annotations

import asyncio

from netmcp.advanced import _parse_ports, _parse_speedtest_ookla, _parse_speedtest_py
from netmcp.common import clamp, grep, strip_ansi, tail
from netmcp.server import build_server
from netmcp.tools import _parse_nethogs, _parse_ss


def test_strip_ansi():
    assert strip_ansi("\x1b[31mred\x1b[0m") == "red"
    assert strip_ansi("a\r\nb\rc") == "a\nbc"
    assert strip_ansi("") == ""


def test_grep_and_tail():
    text = "alpha\nbeta\ngamma\nbeta2"
    hits = grep(text, "beta")
    assert [h["line"] for h in hits] == [2, 4]
    assert tail(text, 2) == "gamma\nbeta2"
    assert tail(text, 0) == text


def test_clamp():
    assert clamp(5, 1, 10) == 5
    assert clamp(-3, 1, 10) == 1
    assert clamp(99, 1, 10) == 10


def test_parse_ss_with_process():
    line = "tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* " \
           'users:(("node",pid=4512,fd=20))'
    rows = _parse_ss(line)
    assert rows[0]["proto"] == "tcp"
    assert rows[0]["state"] == "LISTEN"
    assert rows[0]["local"] == "0.0.0.0:8080"
    assert rows[0]["process"] == "node"
    assert rows[0]["pid"] == 4512


def test_parse_ss_without_process():
    rows = _parse_ss("udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:*")
    assert rows[0]["proto"] == "udp"
    assert "pid" not in rows[0]


def test_parse_ports():
    assert _parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert _parse_ports("bad,443") == [443]
    assert _parse_ports("") == []
    assert 70000 not in _parse_ports("70000")


def test_parse_nethogs():
    text = "/usr/bin/node/4512/1000\t120.5\t890.2\n/usr/bin/curl/9/1000\t1.0\t2.0"
    rows = _parse_nethogs(text)
    procs = {r["process"]: r for r in rows}
    assert procs["node"]["pid"] == 4512
    assert procs["node"]["recv_kbps"] == round(890.2 * 8, 1)


def test_parse_speedtest_variants():
    ookla = _parse_speedtest_ookla(
        {"download": {"bandwidth": 1_250_000}, "upload": {"bandwidth": 625_000},
         "ping": {"latency": 12.3}, "server": {"name": "X"}, "isp": "Y"})
    assert ookla["download_mbps"] == 10.0
    py = _parse_speedtest_py(
        {"download": 10_000_000, "upload": 5_000_000, "ping": 9.9,
         "server": {"sponsor": "Z"}, "client": {"isp": "W"}})
    assert py["download_mbps"] == 10.0


def test_server_registers_tools():
    mcp = build_server()
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    # spot-check a representative spread across modules
    assert {"get_network_status", "get_network_interfaces", "dns_query",
            "tls_cert_info", "port_scan", "capture_packets"} <= names
    assert len(names) >= 30


def test_actions_gated_by_default(monkeypatch):
    monkeypatch.delenv("SYSCONTROL_ALLOW_ACTIONS", raising=False)
    from netmcp.common import require_actions
    assert require_actions() is not None  # disabled => returns error dict
    monkeypatch.setenv("SYSCONTROL_ALLOW_ACTIONS", "1")
    assert require_actions() is None  # enabled => no error
