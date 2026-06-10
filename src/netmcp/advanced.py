"""Advanced network tools: HTTP probing, DNS (dnspython), TLS, port scan,
whois, public-IP, WireGuard, packet capture.

These lean on real libraries (httpx, dnspython) where that yields richer, more
compact data than shelling out, and on system tools (nmap, tcpdump, wg, whois,
speedtest) when present — always with graceful, honest fallbacks.
"""

from __future__ import annotations

import json
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

from .common import clamp, have, require_actions, run


def register(mcp) -> None:  # noqa: C901
    """Attach advanced network tools to the FastMCP server."""

    # ----- HTTP probing ---------------------------------------------------

    @mcp.tool()
    def http_probe(url: str, method: str = "GET", follow_redirects: bool = True,
                   timeout: float = 10.0) -> dict[str, Any]:
        """Probe an HTTP(S) endpoint: status, timing, redirects, slim headers.

        Returns body size (not body) and key headers only — ideal to check if a
        local dev server / API is up without dumping payloads into context.
        """
        import httpx
        timeout = max(1.0, min(30.0, float(timeout)))
        keep = {"content-type", "content-length", "server", "location",
                "cache-control", "set-cookie", "www-authenticate",
                "access-control-allow-origin", "x-powered-by"}
        try:
            t0 = time.perf_counter()
            with httpx.Client(follow_redirects=follow_redirects,
                              timeout=timeout, verify=True) as client:
                r = client.request(method.upper(), url)
            dt = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "url": url, "final_url": str(r.url),
                "status": r.status_code, "reason": r.reason_phrase,
                "elapsed_ms": dt, "http_version": r.http_version,
                "redirects": [str(h.url) for h in r.history],
                "headers": {k: v for k, v in r.headers.items()
                            if k.lower() in keep},
                "body_bytes": len(r.content),
            }
        except Exception as exc:  # noqa: BLE001  (surface any client error)
            return {"url": url, "error": f"{type(exc).__name__}: {exc}"}

    @mcp.tool()
    def get_public_ip() -> dict[str, Any]:
        """Public egress IP + geo/ASN (via ifconfig.co). One cheap call."""
        import httpx
        try:
            with httpx.Client(timeout=8.0) as client:
                r = client.get("https://ifconfig.co/json",
                               headers={"User-Agent": "curl/8"})
            d = r.json()
            return {k: d.get(k) for k in
                    ("ip", "country", "city", "asn", "asn_org", "hostname")}
        except Exception as exc:  # noqa: BLE001
            return {"error": f"{type(exc).__name__}: {exc}"}

    # ----- DNS (dnspython) ------------------------------------------------

    @mcp.tool()
    def dns_query(name: str, record: str = "A", server: str = "",
                  dnssec: bool = False) -> dict[str, Any]:
        """Query any DNS record type, optionally against a specific resolver.

        Args:
            name: domain to look up.
            record: A, AAAA, MX, TXT, NS, CNAME, SOA, SRV, CAA, PTR, ANY...
            server: resolver IP to query directly (e.g. 1.1.1.1); empty=system.
            dnssec: request DNSSEC records.
        """
        import dns.resolver
        import dns.reversename
        try:
            res = dns.resolver.Resolver(configure=True)
            if server:
                res.nameservers = [server]
            res.lifetime = 8.0
            qname = name
            if record.upper() == "PTR" and any(c.isdigit() for c in name):
                qname = str(dns.reversename.from_address(name))
            ans = res.resolve(qname, record.upper(), want_dnssec=dnssec)
            return {
                "name": name, "type": record.upper(),
                "server": server or "system",
                "ttl": ans.rrset.ttl if ans.rrset else None,
                "answers": [r.to_text() for r in ans],
            }
        except Exception as exc:  # noqa: BLE001
            return {"name": name, "type": record.upper(),
                    "error": f"{type(exc).__name__}: {exc}"}

    @mcp.tool()
    def reverse_dns(ip: str) -> dict[str, Any]:
        """PTR lookup for an IP address."""
        try:
            host, *_ = socket.gethostbyaddr(ip)
            return {"ip": ip, "hostname": host}
        except Exception as exc:  # noqa: BLE001
            return {"ip": ip, "error": f"{type(exc).__name__}: {exc}"}

    # ----- TLS ------------------------------------------------------------

    @mcp.tool()
    def tls_cert_info(host: str, port: int = 443) -> dict[str, Any]:
        """Inspect a TLS certificate: issuer, subject, SANs, validity, days left.

        Great for catching soon-to-expire certs on your own services.
        """
        port = clamp(int(port), 1, 65535)
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    proto = ssock.version()
                    cipher = ssock.cipher()
            not_after = cert.get("notAfter")
            days_left = None
            if not_after:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                exp = exp.replace(tzinfo=timezone.utc)
                days_left = (exp - datetime.now(timezone.utc)).days
            sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
            subject = {k: v for t in cert.get("subject", []) for k, v in t}
            issuer = {k: v for t in cert.get("issuer", []) for k, v in t}
            return {
                "host": host, "port": port, "tls_version": proto,
                "cipher": cipher[0] if cipher else None,
                "subject_cn": subject.get("commonName"),
                "issuer_cn": issuer.get("commonName"),
                "not_before": cert.get("notBefore"), "not_after": not_after,
                "days_until_expiry": days_left,
                "sans": sans[:30],
            }
        except Exception as exc:  # noqa: BLE001
            return {"host": host, "port": port,
                    "error": f"{type(exc).__name__}: {exc}"}

    # ----- port / reachability --------------------------------------------

    @mcp.tool()
    def tcp_connect_check(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
        """Can we open a TCP connection to host:port? With connect latency."""
        port = clamp(int(port), 1, 65535)
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                pass
            return {"host": host, "port": port, "open": True,
                    "connect_ms": round((time.perf_counter() - t0) * 1000, 1)}
        except Exception as exc:  # noqa: BLE001
            return {"host": host, "port": port, "open": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    @mcp.tool()
    def port_scan(host: str, ports: str = "22,80,443,3000,5432,8080,8443",
                  timeout: float = 1.0) -> dict[str, Any]:
        """Scan TCP ports on a host (nmap if available, else fast socket scan).

        Args:
            host: target.
            ports: comma list and/or ranges, e.g. "22,80,8000-8100" (cap 1024).
            timeout: per-port timeout for the socket fallback.
        """
        wanted = _parse_ports(ports)
        if not wanted:
            return {"error": "no valid ports parsed"}
        if len(wanted) > 1024:
            return {"error": f"too many ports ({len(wanted)}); cap is 1024"}
        if have("nmap"):
            spec = ",".join(str(p) for p in wanted)
            res = run(["nmap", "-Pn", "-T4", "--open", "-p", spec, host],
                      timeout=min(120, 5 + len(wanted) // 4))
            if res.ok:
                open_ports = []
                for ln in res["stdout"].splitlines():
                    m = _PORT_LINE.match(ln.strip())
                    if m:
                        open_ports.append({"port": int(m.group(1)),
                                           "proto": m.group(2),
                                           "service": m.group(4)})
                return {"host": host, "scanner": "nmap", "open": open_ports}
        # socket fallback
        open_ports = []
        for p in wanted:
            try:
                with socket.create_connection((host, p), timeout=timeout):
                    open_ports.append({"port": p, "proto": "tcp"})
            except OSError:
                continue
        return {"host": host, "scanner": "socket", "open": open_ports,
                "scanned": len(wanted)}

    # ----- whois ----------------------------------------------------------

    @mcp.tool()
    def whois_lookup(query: str) -> dict[str, Any]:
        """WHOIS for a domain or IP (uses the system 'whois' tool; slimmed)."""
        if not have("whois"):
            return {"error": "whois not installed",
                    "hint": "pacman -S whois"}
        res = run(["whois", query], timeout=20)
        if not res.ok and not res["stdout"]:
            return {"error": res.get("stderr") or "whois failed"}
        keep_prefixes = (
            "domain", "registrar", "creation", "created", "updated",
            "expir", "name server", "nserver", "status", "org",
            "country", "cidr", "netname", "inetnum", "netrange", "descr",
        )
        out: dict[str, list[str]] = {}
        for ln in res["stdout"].splitlines():
            if ":" not in ln or ln.startswith(("%", "#")):
                continue
            key, _, val = ln.partition(":")
            k = key.strip().lower()
            v = val.strip()
            if v and any(k.startswith(p) for p in keep_prefixes):
                out.setdefault(k, [])
                if v not in out[k]:
                    out[k].append(v)
        return {"query": query, "fields": out}

    # ----- VPN / WireGuard ------------------------------------------------

    @mcp.tool()
    def get_wireguard_status() -> dict[str, Any]:
        """WireGuard interfaces & peers (handshake age, transfer). Needs 'wg'."""
        if not have("wg"):
            return {"error": "wg not installed", "hint": "pacman -S wireguard-tools"}
        res = run(["wg", "show", "all", "dump"])
        if not res.ok:
            return {"error": res.get("stderr") or "needs root"}
        ifaces: dict[str, Any] = {}
        for ln in res["stdout"].splitlines():
            cols = ln.split("\t")
            if len(cols) == 5:  # interface line
                ifaces[cols[0]] = {"listen_port": cols[2], "peers": []}
            elif len(cols) == 9:  # peer line
                iface = cols[0]
                ifaces.setdefault(iface, {"peers": []})
                hs = cols[5]
                age = (int(time.time()) - int(hs)) if hs.isdigit() and hs != "0" else None
                ifaces[iface]["peers"].append({
                    "endpoint": cols[3], "allowed_ips": cols[4],
                    "last_handshake_s_ago": age,
                    "rx_bytes": int(cols[6]), "tx_bytes": int(cols[7]),
                })
        return {"interfaces": ifaces}

    # ----- bandwidth speedtest --------------------------------------------

    @mcp.tool()
    def run_speedtest() -> dict[str, Any]:
        """Internet speedtest (down/up/ping). Slow (~30s); needs speedtest CLI."""
        for cli, args, parser in (
            ("speedtest", ["--format=json"], _parse_speedtest_ookla),
            ("speedtest-cli", ["--json"], _parse_speedtest_py),
        ):
            if have(cli):
                res = run([cli, *args], timeout=90)
                if res.ok:
                    try:
                        return parser(json.loads(res["stdout"]))
                    except Exception as exc:  # noqa: BLE001
                        return {"error": f"parse: {exc}", "raw": res["stdout"][:500]}
                return {"error": res.get("stderr") or f"{cli} failed"}
        return {"error": "no speedtest CLI found",
                "hint": "pacman -S speedtest-cli  (or Ookla 'speedtest')"}

    # ----- packet capture (privileged) ------------------------------------

    @mcp.tool()
    def capture_packets(iface: str = "any", count: int = 20,
                        bpf_filter: str = "", duration: int = 8) -> dict[str, Any]:
        """[ACTION] Short tcpdump capture, summarised per packet (needs root).

        Gated behind SYSCONTROL_ALLOW_ACTIONS since it taps live traffic.
        Args: iface, count (max 200), bpf_filter (e.g. "port 53"), duration.
        """
        gate = require_actions()
        if gate:
            return gate
        if not have("tcpdump"):
            return {"error": "tcpdump not installed"}
        count = clamp(int(count), 1, 200)
        duration = clamp(int(duration), 1, 30)
        cmd = ["timeout", str(duration), "tcpdump", "-nn", "-l", "-c", str(count),
               "-i", iface]
        if bpf_filter:
            cmd += bpf_filter.split()
        res = run(cmd, timeout=duration + 5)
        lines = [l for l in res["stdout"].splitlines() if l and "tcpdump" not in l]
        if not lines and res.get("stderr"):
            return {"error": res["stderr"], "hint": "tcpdump needs root/CAP_NET_RAW"}
        return {"iface": iface, "filter": bpf_filter, "packets": lines}


# --------------------------------------------------------------------------
# parsers / helpers
# --------------------------------------------------------------------------

import re  # noqa: E402

_PORT_LINE = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)")


def _parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            try:
                lo, hi = chunk.split("-", 1)
                for p in range(int(lo), int(hi) + 1):
                    if 1 <= p <= 65535:
                        ports.add(p)
            except ValueError:
                continue
        else:
            try:
                p = int(chunk)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                continue
    return sorted(ports)


def _parse_speedtest_ookla(d: dict) -> dict[str, Any]:
    dl = d.get("download", {}).get("bandwidth", 0) * 8 / 1e6
    ul = d.get("upload", {}).get("bandwidth", 0) * 8 / 1e6
    return {"engine": "ookla",
            "download_mbps": round(dl, 2), "upload_mbps": round(ul, 2),
            "ping_ms": d.get("ping", {}).get("latency"),
            "server": d.get("server", {}).get("name"),
            "isp": d.get("isp")}


def _parse_speedtest_py(d: dict) -> dict[str, Any]:
    return {"engine": "speedtest-cli",
            "download_mbps": round(d.get("download", 0) / 1e6, 2),
            "upload_mbps": round(d.get("upload", 0) / 1e6, 2),
            "ping_ms": d.get("ping"),
            "server": (d.get("server") or {}).get("sponsor"),
            "isp": (d.get("client") or {}).get("isp")}
