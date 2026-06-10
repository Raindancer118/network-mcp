"""Shared helpers for token-efficient MCP system/network servers.

This module is intentionally dependency-light (stdlib + nothing else) so the
package stays a copy-anywhere unit. Every tool funnels CLI output through these
helpers to strip ANSI noise, enforce hard size limits and return compact JSON.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

# --- formatting -----------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# OSC sequences (e.g. terminal title) terminated by BEL or ST
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def strip_ansi(text: str) -> str:
    """Remove ANSI/OSC escape sequences and stray carriage returns."""
    if not text:
        return ""
    text = _OSC_RE.sub("", text)
    text = _ANSI_RE.sub("", text)
    return text.replace("\r\n", "\n").replace("\r", "")


# --- process discovery ----------------------------------------------------

def which(cmd: str) -> str | None:
    """Absolute path of an executable, or None if not on PATH."""
    return shutil.which(cmd)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# --- command execution ----------------------------------------------------

class CmdResult(dict):
    """dict subclass so it serialises cleanly and is easy to inspect."""

    @property
    def ok(self) -> bool:  # noqa: D401
        return self.get("rc") == 0


def run(
    cmd: list[str],
    *,
    timeout: float = 15.0,
    input_text: str | None = None,
    check_exe: bool = True,
    env: dict[str, str] | None = None,
) -> CmdResult:
    """Run a command, returning a compact CmdResult.

    Never raises for non-zero exit codes — callers get rc/stderr instead so the
    model receives clean structured feedback rather than a stack trace.
    """
    if check_exe and which(cmd[0]) is None:
        return CmdResult(rc=127, stdout="", stderr=f"command not found: {cmd[0]}",
                         missing=cmd[0])
    run_env = {**os.environ, **(env or {})}
    # Strip our own venv/interpreter pollution so Python-based system CLIs
    # resolve their own stdlib/site-packages instead of inheriting ours.
    venv = run_env.get("VIRTUAL_ENV")
    for var in ("PYTHONHOME", "PYTHONPATH", "PYTHONEXECUTABLE",
                "PYTHONSTARTUP", "VIRTUAL_ENV", "UV"):
        run_env.pop(var, None)
    if run_env.get("PATH"):
        parts = run_env["PATH"].split(os.pathsep)
        parts = [p for p in parts
                 if "/.venv/" not in (p + "/")
                 and not (venv and p.startswith(venv))]
        run_env["PATH"] = os.pathsep.join(parts)
    # Force non-interactive, locale-stable, color-free output where possible.
    run_env.setdefault("LC_ALL", "C")
    run_env.setdefault("NO_COLOR", "1")
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=run_env,
        )
    except subprocess.TimeoutExpired:
        return CmdResult(rc=124, stdout="", stderr=f"timeout after {timeout}s",
                         timed_out=True)
    except FileNotFoundError:
        return CmdResult(rc=127, stdout="", stderr=f"command not found: {cmd[0]}",
                         missing=cmd[0])
    except PermissionError as exc:
        return CmdResult(rc=126, stdout="", stderr=f"permission denied: {exc}")
    return CmdResult(
        rc=proc.returncode,
        stdout=strip_ansi(proc.stdout),
        stderr=strip_ansi(proc.stderr),
    )


# --- text slicing ---------------------------------------------------------

def tail(text: str, n: int) -> str:
    lines = text.splitlines()
    return "\n".join(lines[-n:]) if n and len(lines) > n else text


def grep(text: str, pattern: str, *, ignore_case: bool = True,
         max_matches: int = 200, context: int = 0) -> list[dict[str, Any]]:
    """Return matching lines with 1-based line numbers and optional context."""
    flags = re.IGNORECASE if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as exc:
        return [{"error": f"bad regex: {exc}"}]
    lines = text.splitlines()
    out: list[dict[str, Any]] = []
    for i, line in enumerate(lines):
        if rx.search(line):
            entry: dict[str, Any] = {"line": i + 1, "text": line}
            if context:
                lo, hi = max(0, i - context), min(len(lines), i + context + 1)
                entry["context"] = lines[lo:hi]
            out.append(entry)
            if len(out) >= max_matches:
                out.append({"note": f"truncated at {max_matches} matches"})
                break
    return out


# --- action gating --------------------------------------------------------

ACTIONS_ENV = "SYSCONTROL_ALLOW_ACTIONS"


def actions_allowed() -> bool:
    return os.environ.get(ACTIONS_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def require_actions() -> dict[str, str] | None:
    """Return an error dict if mutating actions are disabled, else None."""
    if not actions_allowed():
        return {
            "error": "action disabled",
            "hint": f"set {ACTIONS_ENV}=1 in the MCP server env to enable "
                    f"mutating tools (default is read-only).",
        }
    return None


def clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))
