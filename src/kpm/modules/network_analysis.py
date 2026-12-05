import ipaddress


def analyze_network(network_info):
    findings = []

    interfaces = network_info.get("interfaces", [])
    routes = network_info.get("default_routes", [])
    dns = network_info.get("dns", {})
    proxies = network_info.get("proxies", [])

    # Default route analysis
    if not routes:
        findings.append({
            "code": "NO_DEFAULT_ROUTE",
            "severity": "MEDIUM",
            "title": "No default route detected",
            "evidence": "No default route was found.",
            "explanation": (
                "The system has no detected default route. "
                "Network connectivity may be limited."
            ),
        })
    else:
        findings.append({
            "code": "DEFAULT_ROUTE_PRESENT",
            "severity": "INFO",
            "title": "Default route detected",
            "evidence": ", ".join(
                route.get("interface") or "unknown"
                for route in routes
            ),
            "explanation": (
                "A default route exists. This identifies the "
                "normal network path, not whether traffic uses Tor."
            ),
        })

    # Global IPv6 analysis
    global_ipv6 = []

    for interface in interfaces:
        for address in interface.get("addresses", []):
            if address.get("family") != "inet6":
                continue

            value = address.get("address")

            if not value:
                continue

            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue

            if parsed.is_global:
                global_ipv6.append({
                    "interface": interface.get("name", "unknown"),
                    "address": value,
                })

    if global_ipv6:
        findings.append({
            "code": "GLOBAL_IPV6_PRESENT",
            "severity": "INFO",
            "title": "Global IPv6 address detected",
            "evidence": ", ".join(
                f'{item["interface"]}: {item["address"]}'
                for item in global_ipv6
            ),
            "explanation": (
                "A globally routable IPv6 address is configured. "
                "This does not prove an IPv6 privacy leak, but "
                "IPv6 traffic should be included in later audits."
            ),
        })
    else:
        findings.append({
            "code": "NO_GLOBAL_IPV6_DETECTED",
            "severity": "INFO",
            "title": "No global IPv6 address detected",
            "evidence": "No globally routable IPv6 address was found.",
            "explanation": (
                "Only the addresses visible to this audit were checked. "
                "This does not prove that IPv6 is disabled everywhere."
            ),
        })

    # DNS analysis
    dns_servers = dns.get("servers", [])

    if not dns_servers:
        findings.append({
            "code": "DNS_NOT_DETECTED",
            "severity": "LOW",
            "title": "DNS servers not detected",
            "evidence": "No DNS server address was found.",
            "explanation": (
                "DNS configuration could not be established "
                "from the available sources."
            ),
        })
    else:
        private_servers = []
        other_servers = []

        for server in dns_servers:
            try:
                address = ipaddress.ip_address(server)
            except ValueError:
                other_servers.append(server)
                continue

            if address.is_private or address.is_loopback or address.is_link_local:
                private_servers.append(server)
            else:
                other_servers.append(server)

        if private_servers:
            findings.append({
                "code": "PRIVATE_DNS_RESOLVER",
                "severity": "INFO",
                "title": "Private or local DNS resolver detected",
                "evidence": ", ".join(private_servers),
                "explanation": (
                    "The configured DNS resolver uses a private or local "
                    "address. This is common on home and managed networks "
                    "and does not by itself indicate DNS leakage."
                ),
            })

        if other_servers:
            findings.append({
                "code": "NON_PRIVATE_DNS_RESOLVER",
                "severity": "INFO",
                "title": "Non-private DNS resolver detected",
                "evidence": ", ".join(other_servers),
                "explanation": (
                    "The configured resolver address is not classified "
                    "as private or local. Its operator and actual query "
                    "path have not been verified."
                ),
            })

    # Proxy environment analysis
    if proxies:
        findings.append({
            "code": "PROXY_ENVIRONMENT_PRESENT",
            "severity": "INFO",
            "title": "Proxy environment variables detected",
            "evidence": ", ".join(
                item.get("variable", "unknown")
                for item in proxies
            ),
            "explanation": (
                "Proxy environment variables are configured. "
                "This does not prove that every application uses them."
            ),
        })
    else:
        findings.append({
            "code": "NO_PROXY_ENVIRONMENT",
            "severity": "INFO",
            "title": "No proxy environment variables detected",
            "evidence": "No supported proxy variables were found.",
            "explanation": (
                "Applications may still use independent proxy settings "
                "or other routing mechanisms."
            ),
        })

    # Tor cannot be confirmed by this module.
    findings.append({
        "code": "TOR_STATUS_NOT_VERIFIED",
        "severity": "INFO",
        "title": "Tor routing not verified",
        "evidence": "No application traffic path was tested.",
        "explanation": (
            "This audit does not establish whether system traffic "
            "or individual applications are routed through Tor."
        ),
    })

    return findings
