import json
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from . import dns_manager
from . import tor_manager
from . import traffic_routing


def _run_command(args):
    """Run a read-only system command safely."""
    executable = shutil.which(args[0])

    if not executable:
        return None

    try:
        result = subprocess.run(
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return result.stdout if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _run_json_command(args):
    output = _run_command(args)

    if not output:
        return None

    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return None


def get_interfaces():
    data = _run_json_command(["ip", "-j", "address", "show"])

    if not isinstance(data, list):
        return []

    interfaces = []

    for item in data:
        addresses = []

        for address in item.get("addr_info", []):
            addresses.append({
                "family": address.get("family"),
                "address": address.get("local"),
                "prefix_length": address.get("prefixlen"),
            })

        interfaces.append({
            "name": item.get("ifname", "unknown"),
            "state": item.get("operstate", "unknown"),
            "mac": item.get("address"),
            "addresses": addresses,
        })

    return interfaces


def get_default_routes():
    data = _run_json_command(["ip", "-j", "route", "show", "default"])

    if not isinstance(data, list):
        return []

    routes = []

    for item in data:
        routes.append({
            "interface": item.get("dev"),
            "gateway": item.get("gateway"),
            "metric": item.get("metric"),
            "protocol": item.get("protocol"),
        })

    return routes


def get_dns_servers():
    output = _run_command(["resolvectl", "dns"])

    if output:
        servers = []

        for line in output.splitlines():
            if ":" not in line:
                continue

            _, values = line.split(":", 1)

            for value in values.split():
                if value not in servers:
                    servers.append(value)

        if servers:
            return {
                "source": "resolvectl",
                "servers": servers,
            }

    # Fallback: inspect resolv.conf without changing it.
    servers = []

    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()

            if len(parts) >= 2 and parts[0] == "nameserver":
                if parts[1] not in servers:
                    servers.append(parts[1])
    except OSError:
        pass

    return {
        "source": "/etc/resolv.conf",
        "servers": servers,
    }


def get_proxy_status():
    variables = (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "FTP_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ftp_proxy",
        "no_proxy",
    )

    proxies = []

    for name in variables:
        value = os.environ.get(name)

        if not value:
            continue

        # Do not expose credentials or the full proxy URL.
        try:
            parsed = urlsplit(
                value if "://" in value else f"//{value}"
            )

            proxies.append({
                "variable": name,
                "configured": True,
                "scheme": parsed.scheme or "unspecified",
                "host": parsed.hostname,
                "port": parsed.port,
            })
        except ValueError:
            proxies.append({
                "variable": name,
                "configured": True,
                "scheme": "unparsed",
                "host": None,
                "port": None,
            })

    return proxies


def get_network_info(firewall_root=False):
    interfaces = get_interfaces()

    return {
        "interfaces": interfaces,
        "default_routes": get_default_routes(),
        "dns": get_dns_servers(),
        "dns_details": dns_manager.get_dns_audit([
            item["name"] for item in interfaces
            if item.get("name")
        ]),
        "proxies": get_proxy_status(),
        "tor": tor_manager.get_tor_status(),
        "traffic_routing": traffic_routing.get_traffic_routing_info(firewall_root=firewall_root),
    }
