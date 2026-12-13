import json
import re
import shutil
import subprocess

from . import firewall as firewall_collector


def _run(args, timeout=5):
    executable = shutil.which(args[0])
    if not executable:
        return {"available": False, "stdout": "", "stderr": "command_not_found"}

    try:
        result = subprocess.run(
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "available": True,
            "returncode": result.returncode,
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "available": True,
            "error": "TimeoutExpired",
            "stdout": "",
            "stderr": "command_timed_out",
        }
    except OSError as exc:
        return {
            "available": True,
            "error": type(exc).__name__,
            "stdout": "",
            "stderr": str(exc),
        }


def _json_command(args):
    result = _run(args)
    if not result.get("available") or result.get("returncode") != 0:
        return None
    try:
        return json.loads(result["stdout"] or "[]")
    except (json.JSONDecodeError, TypeError):
        return None


def _collect_ip_json(args):
    data = _json_command(args)
    return data if isinstance(data, list) else None


def get_policy_rules():
    result = {}
    for family, command in (
        ("ipv4", ["ip", "-4", "-j", "rule", "show"]),
        ("ipv6", ["ip", "-6", "-j", "rule", "show"]),
    ):
        data = _collect_ip_json(command)
        if data is None:
            result[family] = {"status": "unavailable", "rules": []}
            continue

        rules = []
        for item in data:
            rules.append({
                "priority": item.get("priority"),
                "source": item.get("src"),
                "destination": item.get("dst"),
                "table": item.get("table"),
                "fwmark": item.get("fwmark"),
                "action": item.get("action"),
            })
        result[family] = {"status": "observed", "rules": rules}

    return result


def get_routing_tables():
    result = {}
    for family, command in (
        ("ipv4", ["ip", "-4", "-j", "route", "show", "table", "all"]),
        ("ipv6", ["ip", "-6", "-j", "route", "show", "table", "all"]),
    ):
        data = _collect_ip_json(command)
        if data is None:
            result[family] = {"status": "unavailable", "routes": []}
            continue

        routes = []
        for item in data:
            routes.append({
                "destination": item.get("dst"),
                "gateway": item.get("gateway"),
                "interface": item.get("dev"),
                "table": item.get("table", "main"),
                "protocol": item.get("protocol"),
                "metric": item.get("metric"),
                "type": item.get("type"),
                "source": item.get("prefsrc"),
            })
        result[family] = {"status": "observed", "routes": routes}

    return result



def get_network_interfaces():
    # Collect every visible link without changing interface state.
    data = _json_command(["ip", "-j", "link", "show"])
    if not isinstance(data, list):
        return {"status": "unavailable", "interfaces": []}

    interfaces = []
    for item in data:
        if not isinstance(item, dict):
            continue
        linkinfo = item.get("linkinfo")
        if not isinstance(linkinfo, dict):
            linkinfo = {}
        interfaces.append({
            "name": item.get("ifname"),
            "kind": linkinfo.get("info_kind"),
            "state": item.get("operstate", "unknown"),
            "master": item.get("master"),
            "link": item.get("link"),
        })
    return {"status": "observed", "interfaces": interfaces}


def get_tunnel_interfaces():
    data = _json_command(["ip", "-j", "link", "show"])
    if not isinstance(data, list):
        return {"status": "unavailable", "interfaces": []}

    markers = ("tun", "tap", "wg", "tailscale", "zt", "vpn")
    found = []

    for item in data:
        name = item.get("ifname", "")
        kind = (item.get("linkinfo") or {}).get("info_kind", "")
        if (
            any(name.lower().startswith(marker) for marker in markers)
            or kind.lower() in {"tun", "wireguard", "gre", "sit", "vti"}
        ):
            found.append({
                "name": name,
                "kind": kind or "name_match",
                "state": item.get("operstate", "unknown"),
            })

    return {"status": "observed", "interfaces": found}


def _summarize_firewall(output, backend):
    lines = output.splitlines()
    rules = [
        line.strip() for line in lines
        if line.strip() and not line.lstrip().startswith("#")
        and not line.startswith(("table ", "chain ", "}"))
    ]

    lowered = "\n".join(rules).lower()

    indicators = {
        "redirect": bool(re.search(r"\bredirect\b", lowered)),
        "tproxy": "tproxy" in lowered,
        "dnat": "dnat" in lowered,
        "masquerade": "masquerade" in lowered,
        "packet_marking": bool(re.search(r"\b(meta mark|ct mark|--set-mark|MARK)\b", lowered)),
        "reject_or_drop": bool(re.search(r"\b(drop|reject)\b", lowered)),
    }

    return {
        "backend": backend,
        "status": "observed",
        "rule_count": len(rules),
        "indicators": indicators,
    }


def _firewall_failure(output):
    if not output.get("available"):
        return "not_installed"

    error = str(output.get("error", "")).lower()
    stderr = str(output.get("stderr", "")).lower()

    if "timeout" in error or "timed_out" in stderr:
        return "timeout"

    permission_markers = (
        "operation not permitted",
        "permission denied",
        "must be root",
        "not permitted",
    )
    if any(marker in stderr for marker in permission_markers):
        return "permission_denied"

    if output.get("error"):
        return "command_error"

    return "command_error"


def _firewall_result(command, backend):
    output = _run(command)

    if output.get("available") and output.get("returncode") == 0:
        return _summarize_firewall(
            output.get("stdout", ""), backend
        )

    return {
        "backend": backend,
        "status": "unavailable",
        "reason": _firewall_failure(output),
        "detail": (
            output.get("stderr")
            or output.get("error")
            or "No additional error information."
        ),
    }


def get_firewall_status():
    return {
        "nftables": _firewall_result(
            ["nft", "-a", "list", "ruleset"], "nftables"
        ),
        "iptables": _firewall_result(
            ["iptables-save"], "iptables"
        ),
        "ip6tables": _firewall_result(
            ["ip6tables-save"], "ip6tables"
        ),
    }


def get_structured_firewall_status(privileged=False):
    return firewall_collector.get_firewall_status(
        privileged=privileged
    )


def get_traffic_routing_info(firewall_root=False):
    return {
        "routing_tables": get_routing_tables(),
        "policy_rules": get_policy_rules(),
        "tunnel_interfaces": get_tunnel_interfaces(),
        "network_interfaces": get_network_interfaces(),
        "firewall": get_structured_firewall_status(privileged=firewall_root),
        "limitations": [
            "Observed routes do not prove the path taken by every application.",
            "Firewall summaries do not establish the complete packet flow.",
            "A local proxy does not imply system-wide traffic redirection.",
            "Unavailable firewall output may be caused by insufficient permissions.",
        ],
    }
