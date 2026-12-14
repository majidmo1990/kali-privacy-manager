import ipaddress
import json
import re
import shutil
import subprocess
from datetime import datetime, timezone


def _run(args, timeout=5):
    executable = shutil.which(args[0])
    if not executable:
        return None, "command_not_found"

    try:
        result = subprocess.run(
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.stdout.strip(), None if result.returncode == 0 else "command_failed"
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except OSError:
        return None, "execution_error"


def _service_state(unit):
    output, error = _run(["systemctl", "is-active", unit])
    if output:
        return output.strip()
    return "unknown" if error in ("command_not_found", "execution_error") else "inactive_or_failed"


def get_tor_status():
    """Read local Tor service, process, SOCKS listener and bootstrap state."""
    services = {
        "tor.service": _service_state("tor.service"),
        "tor@default.service": _service_state("tor@default.service"),
    }

    process_output, process_error = _run(["pgrep", "-a", "-x", "tor"])
    processes = []
    if process_output:
        for line in process_output.splitlines():
            match = re.match(r"^\s*(\d+)\s+(.+)$", line)
            if match:
                processes.append({
                    "pid": int(match.group(1)),
                    "command": match.group(2)[:300],
                })

    listener_output, listener_error = _run(["ss", "-lnt"])
    listeners = []
    if listener_output:
        for line in listener_output.splitlines():
            fields = line.split()
            if len(fields) >= 4 and re.search(r"(?::|\])9050$", fields[3]):
                listeners.append({
                    "protocol": "tcp",
                    "address": fields[3],
                    "port": 9050,
                })

    journal, journal_error = _run([
        "journalctl", "-u", "tor.service",
        "-u", "tor@default.service",
        "-b", "--no-pager", "-n", "300",
    ], timeout=8)

    bootstrap = None
    if journal:
        matches = re.findall(r"Bootstrapped\s+(\d+)%", journal)
        if matches:
            bootstrap = int(matches[-1])

    active = any(value == "active" for value in services.values())
    process_detected = bool(processes)
    listener_detected = bool(listeners)
    bootstrap_complete = bootstrap == 100

    local_checks = {
        "service_active": active,
        "process_detected": process_detected,
        "socks_listener_detected": listener_detected,
        "bootstrap_complete": bootstrap_complete,
    }
    local_ready = all(local_checks.values())

    if local_ready:
        readiness = "ready"
    elif active or process_detected or listener_detected:
        readiness = "partial"
    elif all(value == "inactive" for value in services.values()):
        readiness = "not_ready"
    else:
        readiness = "unknown"

    return {
        "status": "active" if active else "not_active_or_unknown",
        "local_readiness": readiness,
        "local_ready": local_ready,
        "local_checks": local_checks,
        "services": services,
        "process_detected": process_detected,
        "processes": processes,
        "socks_listener_detected": listener_detected,
        "socks_listeners": listeners,
        "bootstrap_percent": bootstrap,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitations": [
            "A running service and SOCKS listener do not prove application traffic uses Tor.",
            "Bootstrap percentage is read from the current boot journal and may be unavailable.",
            "This local check does not verify a Tor circuit or exit address.",
        ],
    }


def test_tor_proxy():
    """Explicit active check through the local SOCKS proxy and Tor Project API."""
    executable = shutil.which("curl")
    if not executable:
        return {
            "status": "not_available",
            "verified": False,
            "error": "curl_not_found",
        }

    try:
        result = subprocess.run(
            [
                executable,
                "-4",
                "--socks5-hostname", "127.0.0.1:9050",
                "--connect-timeout", "10",
                "--max-time", "35",
                "--fail",
                "--silent",
                "--show-error",
                "https://check.torproject.org/api/ip",
            ],
            capture_output=True,
            text=True,
            timeout=40,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "failed",
            "verified": False,
            "error": "timeout",
        }
    except OSError:
        return {
            "status": "failed",
            "verified": False,
            "error": "execution_error",
        }

    if result.returncode != 0:
        detail = " ".join((result.stderr or "").split())[:200]
        return {
            "status": "failed",
            "verified": False,
            "error": "proxy_request_failed",
            "error_detail": detail,
        }

    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        return {
            "status": "inconclusive",
            "verified": False,
            "error": "invalid_api_response",
        }

    if not isinstance(payload, dict):
        return {
            "status": "inconclusive",
            "verified": False,
            "error": "invalid_api_response",
        }

    is_tor = payload.get("IsTor")
    exit_ip = payload.get("IP")

    if not isinstance(is_tor, bool) or not isinstance(exit_ip, str):
        return {
            "status": "inconclusive",
            "verified": False,
            "error": "incomplete_api_response",
        }

    try:
        parsed_ip = ipaddress.ip_address(exit_ip)
    except ValueError:
        return {
            "status": "inconclusive",
            "verified": False,
            "error": "invalid_exit_ip",
        }

    if parsed_ip.version != 4 or not parsed_ip.is_global:
        return {
            "status": "inconclusive",
            "verified": False,
            "error": "invalid_exit_ip",
        }

    return {
        "status": "verified" if is_tor else "not_verified",
        "verified": is_tor,
        "is_tor": is_tor,
        "exit_ip": str(parsed_ip),
        "endpoint": "https://check.torproject.org/api/ip",
        "limitations": [
            "Only this curl request was tested through the local SOCKS proxy.",
            "This does not prove that system-wide or browser traffic uses Tor.",
        ],
    }
