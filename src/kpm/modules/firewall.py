import json
import os
import re
import shutil
import subprocess


def _run(args, privileged=False, timeout=8):
    executable = shutil.which(args[0])
    if not executable:
        return {
            "available": False,
            "reason": "not_installed",
            "stdout": "",
            "stderr": f"{args[0]} not found",
        }

    command = [executable, *args[1:]]

    if privileged and os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            return {
                "available": False,
                "reason": "sudo_not_available",
                "stdout": "",
                "stderr": "sudo is required for explicit privileged collection",
            }
        command = [sudo, "-n", *command]

    try:
        result = subprocess.run(
            command,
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
    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "reason": "timeout",
            "stdout": "",
            "stderr": "command_timed_out",
        }
    except OSError as exc:
        return {
            "available": True,
            "reason": "command_error",
            "stdout": "",
            "stderr": str(exc),
        }


def _failure(result):
    reason = result.get("reason")
    if reason:
        return reason

    if not result.get("available"):
        return "not_installed"

    error = (
        str(result.get("stderr", "")) + " " +
        str(result.get("stdout", ""))
    ).lower()

    if any(x in error for x in (
        "operation not permitted",
        "permission denied",
        "must be root",
        "not permitted",
    )):
        return "permission_denied"

    if result.get("returncode") not in (None, 0):
        return "command_error"

    return "command_error"


def _empty_indicators():
    return {
        "redirect": False,
        "tproxy": False,
        "dnat": False,
        "masquerade": False,
        "packet_marking": False,
        "reject_or_drop": False,
    }


def _indicators_from_text(value):
    text = value.lower()
    return {
        "redirect": bool(re.search(r"\bredirect\b", text)),
        "tproxy": "tproxy" in text,
        "dnat": bool(re.search(r"\bdnat\b", text)),
        "masquerade": "masquerade" in text,
        "packet_marking": bool(re.search(
            r"\b(meta mark|ct mark|--set-mark|--save-mark|mark set|MARK)\b",
            text,
        )),
        "reject_or_drop": bool(re.search(r"\b(drop|reject)\b", text)),
    }


def _merge_indicators(target, source):
    for key, value in source.items():
        target[key] = target.get(key, False) or bool(value)


def _parse_nftables(output):
    document = json.loads(output)
    entries = document.get("nftables")
    if not isinstance(entries, list):
        raise ValueError("Unexpected nftables JSON structure")

    tables = []
    chains = []
    rules = []
    indicators = _empty_indicators()

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        table = entry.get("table")
        if isinstance(table, dict):
            tables.append({
                "family": table.get("family"),
                "name": table.get("name"),
                "handle": table.get("handle"),
            })
            continue

        chain = entry.get("chain")
        if isinstance(chain, dict):
            chains.append({
                "family": chain.get("family"),
                "table": chain.get("table"),
                "name": chain.get("name"),
                "type": chain.get("type"),
                "hook": chain.get("hook"),
                "priority": chain.get("prio"),
                "policy": chain.get("policy"),
                "handle": chain.get("handle"),
            })
            continue

        rule = entry.get("rule")
        if isinstance(rule, dict):
            expressions = rule.get("expr", [])
            expression_text = json.dumps(
                expressions, ensure_ascii=False
            )
            found = _indicators_from_text(expression_text)
            _merge_indicators(indicators, found)

            rules.append({
                "family": rule.get("family"),
                "table": rule.get("table"),
                "chain": rule.get("chain"),
                "handle": rule.get("handle"),
                "expressions": expressions,
                "indicators": found,
            })

    return {
        "backend": "nftables",
        "status": "observed",
        "format": "json",
        "table_count": len(tables),
        "chain_count": len(chains),
        "rule_count": len(rules),
        "tables": tables,
        "chains": chains,
        "rules": rules,
        "indicators": indicators,
    }


def _parse_iptables_save(output, backend):
    table_name = None
    chains = []
    rules = []
    indicators = _empty_indicators()

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("*"):
            table_name = line[1:]
            continue

        if line == "COMMIT":
            table_name = None
            continue

        if line.startswith(":"):
            parts = line[1:].split()
            if parts:
                chains.append({
                    "table": table_name,
                    "name": parts[0],
                    "policy": parts[1] if len(parts) > 1 else None,
                    "counters": parts[2] if len(parts) > 2 else None,
                })
            continue

        if line.startswith(("-A ", "-I ")):
            found = _indicators_from_text(line)
            _merge_indicators(indicators, found)

            match = re.match(r"-(?:A|I)\s+(\S+)", line)
            rules.append({
                "table": table_name,
                "chain": match.group(1) if match else None,
                "expression": line,
                "indicators": found,
            })

    return {
        "backend": backend,
        "status": "observed",
        "format": "iptables-save",
        "table_count": len({
            item["table"] for item in chains if item.get("table")
        }),
        "chain_count": len(chains),
        "rule_count": len(rules),
        "tables": sorted({
            item["table"] for item in chains if item.get("table")
        }),
        "chains": chains,
        "rules": rules,
        "indicators": indicators,
    }


def _collect(command, backend, parser, privileged=False):
    result = _run(command, privileged=privileged)

    if not result.get("available") or result.get("returncode") != 0:
        return {
            "backend": backend,
            "status": "unavailable",
            "reason": _failure(result),
            "detail": (
                result.get("stderr")
                or result.get("reason")
                or "No additional error information."
            ),
        }

    try:
        return parser(result.get("stdout", ""), backend) if parser == _parse_iptables_save else parser(result.get("stdout", ""))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        return {
            "backend": backend,
            "status": "unavailable",
            "reason": "parse_error",
            "detail": str(exc),
        }


def get_firewall_status(privileged=False):
    """Collect firewall configuration without changing system state."""
    return {
        "nftables": _collect(
            ["nft", "-j", "-a", "list", "ruleset"],
            "nftables",
            _parse_nftables,
            privileged,
        ),
        "iptables": _collect(
            ["iptables-save"],
            "iptables",
            _parse_iptables_save,
            privileged,
        ),
        "ip6tables": _collect(
            ["ip6tables-save"],
            "ip6tables",
            _parse_iptables_save,
            privileged,
        ),
        "collection": {
            "privileged_requested": bool(privileged),
            "read_only": True,
        },
    }
