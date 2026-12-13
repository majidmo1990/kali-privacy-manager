import os
import shutil
from pathlib import Path

from kpm.modules.tool_models import ToolInfo, ToolRisk, ToolStatus


# Risk represents potential operational impact, not a security verdict.
TOOL_CATALOG = {
    "curl": {
        "category": "network_client",
        "description": "Transfers data using supported network protocols.",
        "risk": ToolRisk.MEDIUM,
        "network_required": True,
        "capabilities": ("network_transfer",),
        "privilege_profile": "user_context",
    },
    "wget": {
        "category": "network_client",
        "description": "Downloads data from network resources.",
        "risk": ToolRisk.MEDIUM,
        "network_required": True,
        "capabilities": ("network_download",),
        "privilege_profile": "user_context",
    },
    "tor": {
        "category": "privacy",
        "description": "Tor service executable.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("service_control",),
        "privilege_profile": "usually_user",
    },
    "torsocks": {
        "category": "privacy",
        "description": "Runs supported applications through Tor SOCKS.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("proxy_execution",),
        "privilege_profile": "user_context",
    },
    "proxychains4": {
        "category": "privacy",
        "description": "Routes supported applications through configured proxies.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("proxy_execution",),
        "privilege_profile": "user_context",
    },
    "nmap": {
        "category": "network_scanner",
        "description": "Network discovery and security auditing utility.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("network_scanning",),
        "privilege_profile": "operation_dependent",
    },
    "tcpdump": {
        "category": "network_analyzer",
        "description": "Captures and inspects network packets.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("packet_capture",),
        "privilege_profile": "often_root_or_capabilities",
    },
    "tshark": {
        "category": "network_analyzer",
        "description": "Command-line network protocol analyzer.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("packet_analysis",),
        "privilege_profile": "operation_dependent",
    },
    "wireshark": {
        "category": "network_analyzer",
        "description": "Graphical network protocol analyzer.",
        "risk": ToolRisk.HIGH,
        "network_required": True,
        "capabilities": ("packet_analysis",),
        "privilege_profile": "operation_dependent",
    },
    "ip": {
        "category": "network_management",
        "description": "Displays and manages network interfaces and routes.",
        "risk": ToolRisk.HIGH,
        "capabilities": ("network_configuration",),
        "privilege_profile": "operation_dependent",
        "network_required": False,
    },
    "nmcli": {
        "category": "network_management",
        "description": "NetworkManager command-line interface.",
        "risk": ToolRisk.HIGH,
        "capabilities": ("network_configuration",),
        "privilege_profile": "operation_dependent",
        "network_required": False,
    },
    "resolvectl": {
        "category": "dns_management",
        "description": "Inspects and manages systemd-resolved.",
        "risk": ToolRisk.HIGH,
        "capabilities": ("dns_configuration",),
        "privilege_profile": "operation_dependent",
        "network_required": False,
    },
    "nft": {
        "category": "firewall",
        "description": "Inspects and manages nftables rules.",
        "risk": ToolRisk.CRITICAL,
        "capabilities": ("firewall_management",),
        "privilege_profile": "operation_dependent",
        "network_required": False,
    },
    "iptables": {
        "category": "firewall",
        "description": "Inspects and manages packet filtering rules.",
        "risk": ToolRisk.CRITICAL,
        "capabilities": ("firewall_management",),
        "privilege_profile": "operation_dependent",
        "network_required": False,
    },
    "macchanger": {
        "category": "mac_management",
        "description": "Inspects or changes network interface MAC addresses.",
        "risk": ToolRisk.HIGH,
        "capabilities": ("mac_configuration",),
        "privilege_profile": "usually_root",
        "network_required": False,
    },
    "openssl": {
        "category": "cryptography",
        "description": "Cryptographic and TLS utility.",
        "risk": ToolRisk.MEDIUM,
        "capabilities": ("cryptographic_operations",),
        "privilege_profile": "user_context",
        "network_required": False,
    },
}


def discover_tools(names=None):
    """Discover catalogued executables without executing them."""
    selected = tuple(TOOL_CATALOG) if names is None else tuple(names)

    if len(selected) != len(set(selected)):
        raise ValueError("Duplicate tool names are not allowed.")

    unknown = set(selected) - TOOL_CATALOG.keys()
    if unknown:
        raise ValueError(
            f"Unsupported tool names: {', '.join(sorted(unknown))}"
        )

    results = []

    for name in selected:
        metadata = TOOL_CATALOG[name]
        executable = shutil.which(name)

        if executable is None:
            results.append(
                ToolInfo(
                    name=name,
                    executable=None,
                    status=ToolStatus.MISSING,
                    **metadata,
                )
            )
            continue

        path = Path(executable)

        if not path.is_file() or not os.access(path, os.X_OK):
            results.append(
                ToolInfo(
                    name=name,
                    executable=str(path),
                    status=ToolStatus.NOT_EXECUTABLE,
                    **metadata,
                )
            )
            continue

        results.append(
            ToolInfo(
                name=name,
                executable=str(path),
                status=ToolStatus.AVAILABLE,
                **metadata,
            )
        )

    return results
