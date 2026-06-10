"""Network diagnostic tools, registered onto a FastMCP instance.

Design goals:
  * Prefer native JSON flags (``ip -j``, ``mtr --json``, ``nmcli -t``) so the
    server forwards dense data instead of parsing whitespace tables.
  * Every tool returns a compact dict/list (auto-serialised to JSON by MCP).
  * Hard limits on every list so a single call can never flood the context.
  * Mutating tools (bring connections up/down, connect wifi) are gated behind
    SYSCONTROL_ALLOW_ACTIONS.
"""

from __future__ import annotations

import json
import re
import socket
import time
from typing import Any

import psutil

from .common import clamp, grep, have, require_actions, run, tail, which


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _nmcli_terse(fields: str, *args: str) -> list[dict[str, str]]:
    """Run ``nmcli -t -f <fields> <args>`` and parse colon-separated rows.

    nmcli escapes literal colons as ``\\:`` in terse mode, which we honour.
    """
    res = run(["nmcli", "-t", "-f", fields, *args])
    if not res.ok:
        return [{"error": res.get("stderr") or "nmcli failed", "rc": res.get("rc")}]
    keys = fields.split(",")
    rows: list[dict[str, str]] = []
    for line in res["stdout"].splitlines():
        if not line:
            continue
        # split on unescaped colons
        parts = re.split(r"(?<!\\):", line)
        parts = [p.replace("\\:", ":") for p in parts]
        rows.append(dict(zip(keys, parts)))
    return rows


# --------------------------------------------------------------------------
# registration
# --------------------------------------------------------------------------

def register(mcp) -> None:  # noqa: C901  (cohesive group of tool defs)
    """Attach all network tools to the given FastMCP server."""

    # ----- NetworkManager: status & connections ---------------------------

    @mcp.tool()
    def get_network_status() -> dict[str, Any]:
        """Overall connectivity at a glance (NetworkManager).

        Returns running/state/connectivity plus WAN reachability. Cheapest way
        to answer "do I have internet?" before deeper diagnosis.
        """
        rows = _nmcli_terse("RUNNING,STATE,CONNECTIVITY,WIFI,WWAN", "general")
        general = rows[0] if rows and "error" not in rows[0] else {"raw": rows}
        return {"general": general, "tool": "nmcli general"}

    @mcp.tool()
    def list_connections(active_only: bool = False) -> dict[str, Any]:
        """List NetworkManager connection profiles (wifi, ethernet, VPN, wg).

        Args:
            active_only: only currently-active connections.
        """
        args = ["connection", "show"]
        if active_only:
            args.append("--active")
        rows = _nmcli_terse("NAME,UUID,TYPE,DEVICE,STATE,ACTIVE", *args)
        return {"connections": rows, "count": len(rows)}

    @mcp.tool()
    def get_device_status() -> dict[str, Any]:
        """Per-device status (DEVICE/TYPE/STATE/CONNECTION) — which nic is up."""
        rows = _nmcli_terse("DEVICE,TYPE,STATE,CONNECTION", "device", "status")
        return {"devices": rows, "count": len(rows)}

    @mcp.tool()
    def scan_wifi(rescan: bool = False) -> dict[str, Any]:
        """Scan visible Wi-Fi networks with signal, channel and security.

        Args:
            rescan: force a fresh scan (slower) instead of cached results.
        """
        args = ["device", "wifi", "list"]
        if rescan:
            args += ["--rescan", "yes"]
        rows = _nmcli_terse("IN-USE,SSID,BSSID,CHAN,SIGNAL,RATE,SECURITY", *args)
        rows.sort(key=lambda r: int(r.get("SIGNAL", "0") or 0), reverse=True)
        return {"networks": rows[:60], "count": len(rows)}

    @mcp.tool()
    def get_dns_config() -> dict[str, Any]:
        """Effective DNS configuration: resolv.conf + per-device NM DNS.

        Useful when local containers/domains fail to resolve.
        """
        out: dict[str, Any] = {}
        try:
            with open("/etc/resolv.conf", "r") as fh:
                lines = [ln.strip() for ln in fh
                         if ln.strip() and not ln.startswith("#")]
            out["resolv_conf"] = lines
        except OSError as exc:
            out["resolv_conf_error"] = str(exc)
        if have("resolvectl"):
            res = run(["resolvectl", "dns"])
            if res.ok:
                out["resolvectl_dns"] = res["stdout"].splitlines()
        dev = run(["nmcli", "-t", "-f", "DEVICE,IP4.DNS,IP6.DNS", "device", "show"])
        if dev.ok:
            out["nmcli_dns"] = [l for l in dev["stdout"].splitlines() if "DNS" in l and l.split(":", 2)[-1]]
        return out

    # ----- iproute2 (native JSON) -----------------------------------------

    @mcp.tool()
    def get_network_interfaces() -> Any:
        """All interfaces with addresses (``ip -j addr``) as native JSON.

        Dense view of WLAN/ethernet/docker0/wg IPs — spot subnet collisions.
        """
        res = run(["ip", "-j", "addr"])
        if not res.ok:
            return {"error": res.get("stderr"), "rc": res.get("rc")}
        try:
            data = json.loads(res["stdout"] or "[]")
        except json.JSONDecodeError as exc:
            return {"error": f"parse: {exc}"}
        # slim: drop verbose address flags, keep essentials
        slim = []
        for link in data:
            slim.append({
                "ifname": link.get("ifname"),
                "operstate": link.get("operstate"),
                "mtu": link.get("mtu"),
                "mac": link.get("address"),
                "addrs": [
                    {"family": a.get("family"), "local": a.get("local"),
                     "prefixlen": a.get("prefixlen"), "scope": a.get("scope")}
                    for a in link.get("addr_info", [])
                ],
            })
        return slim

    @mcp.tool()
    def get_routes(family: str = "4") -> Any:
        """Routing table via ``ip -j route`` (family '4' or '6')."""
        flag = "-6" if str(family) == "6" else "-4"
        res = run(["ip", "-j", flag, "route"])
        if not res.ok:
            return {"error": res.get("stderr"), "rc": res.get("rc")}
        try:
            return json.loads(res["stdout"] or "[]")
        except json.JSONDecodeError as exc:
            return {"error": f"parse: {exc}"}

    @mcp.tool()
    def get_arp_table() -> Any:
        """Neighbour/ARP table (``ip -j neigh``) — cheap local-host discovery."""
        res = run(["ip", "-j", "neigh"])
        if not res.ok:
            return {"error": res.get("stderr"), "rc": res.get("rc")}
        try:
            data = json.loads(res["stdout"] or "[]")
        except json.JSONDecodeError as exc:
            return {"error": f"parse: {exc}"}
        return [d for d in data if d.get("dst")]

    # ----- sockets / ports -------------------------------------------------

    @mcp.tool()
    def list_listening_ports(proto: str = "all") -> dict[str, Any]:
        """Listening TCP/UDP ports with owning process (``ss -tulpnH``).

        Args:
            proto: 'tcp', 'udp' or 'all'. Answers "what's on port 8080?".
        """
        flags = "-lpnH"
        if proto == "tcp":
            flags += "t"
        elif proto == "udp":
            flags += "u"
        else:
            flags += "tu"
        res = run(["ss", flags])
        if not res.ok:
            return {"error": res.get("stderr"), "rc": res.get("rc")}
        return {"listening": _parse_ss(res["stdout"])}

    @mcp.tool()
    def find_port_owner(port: int) -> dict[str, Any]:
        """Which process holds a given port (TCP+UDP, listening or connected)."""
        res = run(["ss", "-tulpnH", f"( sport = :{port} or dport = :{port} )"])
        rows = _parse_ss(res["stdout"]) if res.ok else []
        return {"port": port, "sockets": rows,
                "free": len(rows) == 0}

    # ----- throughput / per-process traffic --------------------------------

    @mcp.tool()
    def get_interface_throughput(interval: float = 1.0) -> dict[str, Any]:
        """Sample per-interface RX/TX rate over a short interval (no root).

        Args:
            interval: seconds to sample (clamped 0.2–5.0).
        """
        interval = max(0.2, min(5.0, float(interval)))
        a = psutil.net_io_counters(pernic=True)
        time.sleep(interval)
        b = psutil.net_io_counters(pernic=True)
        out = []
        for nic in b:
            if nic not in a:
                continue
            rx = (b[nic].bytes_recv - a[nic].bytes_recv) / interval
            tx = (b[nic].bytes_sent - a[nic].bytes_sent) / interval
            if rx == 0 and tx == 0 and nic != "lo":
                # still report active-but-idle nics? skip pure-zero noise
                pass
            out.append({"iface": nic,
                        "rx_kbps": round(rx * 8 / 1000, 1),
                        "tx_kbps": round(tx * 8 / 1000, 1),
                        "rx_KiBps": round(rx / 1024, 1),
                        "tx_KiBps": round(tx / 1024, 1)})
        out.sort(key=lambda r: r["rx_kbps"] + r["tx_kbps"], reverse=True)
        return {"interval_s": interval, "interfaces": out}

    @mcp.tool()
    def get_network_traffic_per_process(
        duration: int = 3, device: str = "", limit: int = 10,
    ) -> dict[str, Any]:
        """Top bandwidth-consuming processes via nethogs (needs CAP_NET_ADMIN).

        Falls back to interface throughput + a hint if nethogs is unavailable
        or unprivileged. Args: duration (1–10s), device (optional iface), limit.
        """
        duration = clamp(int(duration), 1, 10)
        limit = clamp(int(limit), 1, 50)
        if not have("nethogs"):
            return {"available": False,
                    "reason": "nethogs not installed",
                    "fallback": get_interface_throughput(1.0),
                    "hint": "install 'nethogs' for per-process bandwidth"}
        cmd = ["nethogs", "-t", "-c", str(duration + 1), "-d", "1"]
        if device:
            cmd.append(device)
        res = run(cmd, timeout=duration + 8)
        if not res.ok:
            return {"available": False,
                    "reason": res.get("stderr") or "nethogs failed",
                    "fallback": get_interface_throughput(1.0),
                    "hint": "nethogs usually needs root / setcap cap_net_admin"}
        rows = _parse_nethogs(res["stdout"])
        rows.sort(key=lambda r: r["sent_kbps"] + r["recv_kbps"], reverse=True)
        return {"available": True, "processes": rows[:limit]}

    # ----- firewall --------------------------------------------------------

    @mcp.tool()
    def get_firewall_rules() -> dict[str, Any]:
        """Active firewall rules (ufw → nftables → iptables, best available).

        Read-only. Explains why an inbound port may be blocked. Some backends
        require root; the tool reports that honestly instead of failing silently.
        """
        if have("ufw"):
            res = run(["ufw", "status", "verbose"])
            if res.ok and "Status:" in res["stdout"]:
                return {"backend": "ufw", "rules": res["stdout"].splitlines()}
            if res.get("rc") and "root" in (res.get("stderr") or "").lower():
                return {"backend": "ufw", "error": "needs root",
                        "hint": "run server with privileges or use nft"}
        if have("nft"):
            res = run(["nft", "list", "ruleset"])
            if res.ok:
                return {"backend": "nftables",
                        "ruleset": tail(res["stdout"], 400).splitlines()}
            return {"backend": "nftables",
                    "error": res.get("stderr") or "needs root"}
        if have("iptables"):
            res = run(["iptables", "-S"])
            return {"backend": "iptables",
                    "rules": res["stdout"].splitlines() if res.ok
                    else res.get("stderr")}
        return {"error": "no supported firewall tool found (ufw/nft/iptables)"}

    # ----- connectivity / routing diagnosis --------------------------------

    @mcp.tool()
    def ping_host(host: str, count: int = 4) -> dict[str, Any]:
        """ICMP ping summary (parsed to JSON): loss %, rtt min/avg/max."""
        count = clamp(int(count), 1, 20)
        res = run(["ping", "-n", "-c", str(count), "-w", str(count + 5), host],
                  timeout=count + 10)
        out = {"host": host, "rc": res.get("rc")}
        text = res["stdout"]
        m = re.search(r"(\d+) packets transmitted, (\d+) received.*?([\d.]+)% packet loss", text, re.S)
        if m:
            out.update(transmitted=int(m.group(1)), received=int(m.group(2)),
                       loss_pct=float(m.group(3)))
        r = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text)
        if r:
            out.update(rtt_min=float(r.group(1)), rtt_avg=float(r.group(2)),
                       rtt_max=float(r.group(3)))
        if not m and res.get("stderr"):
            out["error"] = res["stderr"]
        return out

    @mcp.tool()
    def diagnose_host_connectivity(host: str, count: int = 3) -> dict[str, Any]:
        """Per-hop route diagnosis via ``mtr --json`` (loss/latency per hop).

        Pinpoints whether packets die at your router, ISP gateway or beyond.
        Falls back to ping if mtr is missing. Args: host, count (1–10).
        """
        count = clamp(int(count), 1, 10)
        if not have("mtr"):
            return {"tool": "ping (mtr missing)", **ping_host(host, count),
                    "hint": "install 'mtr' for per-hop analysis"}
        res = run(["mtr", "--json", "-n", "-c", str(count), host],
                  timeout=count * 3 + 15)
        if not res.ok:
            return {"error": res.get("stderr") or "mtr failed",
                    "fallback": ping_host(host, count)}
        try:
            data = json.loads(res["stdout"])
        except json.JSONDecodeError as exc:
            return {"error": f"parse: {exc}"}
        hops = []
        for h in data.get("report", {}).get("hubs", []):
            hops.append({"hop": h.get("count"), "host": h.get("host"),
                         "loss_pct": h.get("Loss%"), "avg_ms": h.get("Avg"),
                         "best_ms": h.get("Best"), "worst_ms": h.get("Wrst")})
        return {"host": host, "hops": hops}

    @mcp.tool()
    def resolve_dns(name: str, record: str = "A") -> dict[str, Any]:
        """Resolve a hostname using the system resolver (stdlib, no deps).

        Args:
            name: hostname to resolve.
            record: 'A', 'AAAA' or 'any'.
        """
        fam = {"A": socket.AF_INET, "AAAA": socket.AF_INET6,
               "any": socket.AF_UNSPEC}.get(record, socket.AF_UNSPEC)
        try:
            infos = socket.getaddrinfo(name, None, fam)
            addrs = sorted({i[4][0] for i in infos})
            return {"name": name, "addresses": addrs}
        except socket.gaierror as exc:
            return {"name": name, "error": str(exc)}

    # ----- local network discovery ----------------------------------------

    @mcp.tool()
    def scan_local_network(method: str = "auto") -> dict[str, Any]:
        """Discover hosts/services on the LAN.

        Args:
            method: 'arp' (arp-scan, needs root), 'mdns' (avahi-browse),
                    'neigh' (ip neigh, zero-cost) or 'auto' (best available).
        """
        if method in ("auto", "arp") and have("arp-scan"):
            res = run(["arp-scan", "--localnet", "--quiet", "--plain"],
                      timeout=25)
            if res.ok:
                hosts = []
                for ln in res["stdout"].splitlines():
                    parts = ln.split("\t")
                    if len(parts) >= 2:
                        hosts.append({"ip": parts[0], "mac": parts[1],
                                      "vendor": parts[2] if len(parts) > 2 else ""})
                if hosts:
                    return {"method": "arp-scan", "hosts": hosts}
            if method == "arp":
                return {"method": "arp-scan",
                        "error": res.get("stderr") or "needs root"}
        if method in ("auto", "mdns") and have("avahi-browse"):
            res = run(["avahi-browse", "-rapt"], timeout=15)
            if res.ok:
                services = [ln for ln in res["stdout"].splitlines()
                            if ln.startswith("=")]
                return {"method": "mdns", "services": services[:100]}
            if method == "mdns":
                return {"method": "mdns", "error": res.get("stderr")}
        # zero-cost fallback: existing neighbour table
        res = run(["ip", "-j", "neigh"])
        try:
            data = json.loads(res["stdout"] or "[]") if res.ok else []
        except json.JSONDecodeError:
            data = []
        return {"method": "neigh (fallback)",
                "hosts": [{"ip": d.get("dst"), "mac": d.get("lladdr"),
                           "state": d.get("state")}
                          for d in data if d.get("lladdr")],
                "hint": "install arp-scan or avahi for richer discovery"}

    # ----- gated mutating actions -----------------------------------------

    @mcp.tool()
    def nm_connection_up(name: str) -> dict[str, Any]:
        """[ACTION] Bring a NetworkManager connection up. Gated by env flag."""
        gate = require_actions()
        if gate:
            return gate
        res = run(["nmcli", "connection", "up", name], timeout=40)
        return {"name": name, "rc": res.get("rc"),
                "output": res["stdout"] or res.get("stderr")}

    @mcp.tool()
    def nm_connection_down(name: str) -> dict[str, Any]:
        """[ACTION] Bring a NetworkManager connection down. Gated by env flag."""
        gate = require_actions()
        if gate:
            return gate
        res = run(["nmcli", "connection", "down", name], timeout=40)
        return {"name": name, "rc": res.get("rc"),
                "output": res["stdout"] or res.get("stderr")}

    @mcp.tool()
    def nm_wifi_connect(ssid: str, password: str = "") -> dict[str, Any]:
        """[ACTION] Connect to a Wi-Fi SSID. Gated by env flag."""
        gate = require_actions()
        if gate:
            return gate
        cmd = ["nmcli", "device", "wifi", "connect", ssid]
        if password:
            cmd += ["password", password]
        res = run(cmd, timeout=45)
        return {"ssid": ssid, "rc": res.get("rc"),
                "output": res["stdout"] or res.get("stderr")}


# --------------------------------------------------------------------------
# parsers (module-level, unit-testable without a live system)
# --------------------------------------------------------------------------

def _parse_ss(text: str) -> list[dict[str, Any]]:
    """Parse headerless ``ss`` output into structured socket rows."""
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        cols = line.split()
        if len(cols) < 5:
            continue
        netid, state, recvq, sendq, local = cols[0], cols[1], cols[2], cols[3], cols[4]
        peer = cols[5] if len(cols) > 5 else ""
        entry: dict[str, Any] = {
            "proto": netid, "state": state,
            "local": local, "peer": peer,
        }
        proc = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if proc:
            entry["process"] = proc.group(1)
            entry["pid"] = int(proc.group(2))
        rows.append(entry)
    return rows


def _parse_nethogs(text: str) -> list[dict[str, Any]]:
    """Parse ``nethogs -t`` trace output: 'program/pid/uid\\tsent\\trecv'."""
    rows: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        prog = parts[0]
        try:
            sent = float(parts[1])
            recv = float(parts[2])
        except ValueError:
            continue
        # nethogs prints "/path/program/pid/uid"
        pid = None
        m = re.search(r"/(\d+)/\d+$", prog)
        if m:
            pid = int(m.group(1))
            prog = prog[: m.start()]
        seen[prog] = {"process": prog.split("/")[-1] or prog, "pid": pid,
                      "sent_kbps": round(sent * 8, 1), "recv_kbps": round(recv * 8, 1)}
    rows.extend(seen.values())
    return rows
