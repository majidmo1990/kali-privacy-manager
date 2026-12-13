import ipaddress

from .traffic_routing_analysis import analyze_traffic_routing
from .firewall_analysis import analyze_firewall


_ALLOWED_STATUSES = {
    "observed", "suspected", "not_detected",
    "not_verified", "inconclusive",
}
_ALLOWED_CONFIDENCE = {
    "high", "moderate", "low", "unknown", "not_assessed",
}


def _make_finding(finding, confidence, limitations, status):
    required = ("code", "severity", "title", "evidence", "explanation")
    if any(key not in finding for key in required):
        raise ValueError("Finding is missing a required field.")

    observation, interpretation = confidence
    if observation not in _ALLOWED_CONFIDENCE:
        raise ValueError("Invalid observation confidence.")
    if interpretation not in _ALLOWED_CONFIDENCE:
        raise ValueError("Invalid interpretation confidence.")
    if status not in _ALLOWED_STATUSES:
        raise ValueError("Invalid finding status.")
    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("Invalid finding limitations.")

    result = dict(finding)
    result["confidence"] = {
        "observation": observation,
        "interpretation": interpretation,
    }
    result["limitations"] = list(limitations)
    result["status"] = status
    return result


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
                "title": "Non-private DNS address detected",
                "evidence": ", ".join(other_servers),
                "explanation": (
                    "The configured DNS resolver uses an address that "
                    "is not classified as private or local. A public "
                    "address does not by itself indicate an unsafe DNS "
                    "configuration or reveal whether queries are encrypted. "
                    "The resolver operator and actual query path have "
                    "not been independently verified."
                ),
            })

    # Optional active DNS integrity analysis
    integrity = network_info.get("dns_integrity")

    if isinstance(integrity, dict):
        summary = integrity.get("summary", {})
        dns_classes = summary.get("dns_response_classifications", {})
        transport_classes = summary.get(
            "encrypted_transport_classifications", {}
        )

        suspected = dns_classes.get("suspected_rewrite", 0)
        inconclusive = dns_classes.get("inconclusive", 0)
        neither_verified = transport_classes.get("neither_verified", 0)
        verified_dot = summary.get("verified_dot", 0)
        verified_doh = summary.get("verified_doh", 0)

        unexpected = summary.get("unexpected_private_answers", [])
        probe_names = sorted({
            item.get("name")
            for item in unexpected
            if isinstance(item, dict) and item.get("name")
        })

        if suspected:
            findings.append({
                "code": "DNS_RESPONSE_REWRITE_SUSPECTED",
                "severity": "MEDIUM",
                "title": "DNS response rewriting suspected",
                "evidence": (
                    f"{suspected} resolver(s) classified as suspected rewrite; "
                    f"affected probe names: {', '.join(probe_names) or 'not specified'}."
                ),
                "explanation": (
                    "The active read-only checks observed unexpected private "
                    "addresses in responses for selected DNS probe names. "
                    "This is evidence of an anomalous or modified DNS response, "
                    "but does not identify the device, network segment, or party "
                    "responsible. Some managed or captive networks may provide "
                    "intentional private responses."
                ),
            })
        elif inconclusive:
            findings.append({
                "code": "DNS_RESPONSE_CHECK_INCONCLUSIVE",
                "severity": "INFO",
                "title": "DNS response integrity check inconclusive",
                "evidence": f"{inconclusive} resolver(s) had inconclusive DNS response checks.",
                "explanation": (
                    "The active probes did not provide enough evidence to "
                    "classify DNS responses as normal or rewritten."
                ),
            })

        if neither_verified:
            findings.append({
                "code": "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED",
                "severity": "INFO",
                "title": "Encrypted DNS transport not verified",
                "evidence": (
                    f"{neither_verified} resolver(s) had neither DoT nor DoH "
                    f"verified; verified DoT: {verified_dot}; "
                    f"verified DoH: {verified_doh}."
                ),
                "explanation": (
                    "The active checks could not verify DNS-over-TLS or "
                    "DNS-over-HTTPS to the tested resolver endpoints. "
                    "A failed test does not prove interception and does not "
                    "establish the transport used by every application."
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

    # Local Tor status is informative, but does not prove traffic routing.
    tor = network_info.get("tor", {})
    if isinstance(tor, dict):
        services = tor.get("services", {})
        active_services = [
            name for name, state in services.items() if state == "active"
        ]
        evidence_parts = []
        if active_services:
            evidence_parts.append("active service(s): " + ", ".join(active_services))
        else:
            evidence_parts.append("no active Tor service detected")
        evidence_parts.append(
            "SOCKS listener detected: "
            + ("yes" if tor.get("socks_listener_detected") else "no")
        )
        bootstrap = tor.get("bootstrap_percent")
        if isinstance(bootstrap, int):
            evidence_parts.append(f"bootstrap reported: {bootstrap}%")
        tor_evidence = "; ".join(evidence_parts)
    else:
        tor_evidence = "Local Tor status unavailable."

    tor_test = network_info.get("tor_test", {})
    tor_request_verified = (
        isinstance(tor_test, dict)
        and tor_test.get("verified") is True
        and tor_test.get("is_tor") is True
    )

    if tor_request_verified:
        findings.append({
            "code": "TOR_SOCKS_REQUEST_VERIFIED",
            "severity": "INFO",
            "title": "Tor SOCKS request verified",
            "evidence": (
                "The explicit Tor Project check confirmed that the "
                "tested request used a Tor exit."
            ),
            "explanation": (
                "One request through the local SOCKS proxy was verified "
                "by the Tor Project endpoint. This does not establish "
                "that other applications, the browser, or all system "
                "traffic use Tor."
            ),
        })

    routing_explanation = (
        "A Tor SOCKS request was verified, but this audit does not "
        "establish whether system-wide or browser traffic uses Tor."
        if tor_request_verified else
        "Local service, process, listener, and bootstrap information "
        "can indicate that Tor is running. This audit does not test "
        "an application request through SOCKS and does not establish "
        "whether system or browser traffic uses Tor."
    )

    findings.append({
        "code": "TOR_STATUS_NOT_VERIFIED",
        "severity": "INFO",
        "title": "Tor service status observed; traffic routing not verified",
        "evidence": tor_evidence,
        "explanation": routing_explanation,
    })


    # Standard confidence, status, and limitations metadata
    profiles = {
        "NO_DEFAULT_ROUTE": (("high", "moderate"), [
            "The check only covers routes visible to this audit."
        ], "not_detected"),
        "DEFAULT_ROUTE_PRESENT": (("high", "high"), [
            "A default route does not establish the path used by every application."
        ], "observed"),
        "GLOBAL_IPV6_PRESENT": (("high", "high"), [
            "Address presence does not prove that IPv6 traffic is exposed externally."
        ], "observed"),
        "NO_GLOBAL_IPV6_DETECTED": (("high", "low"), [
            "This does not prove IPv6 is disabled on every interface or application."
        ], "not_detected"),
        "DNS_NOT_DETECTED": (("moderate", "low"), [
            "DNS may be configured through a source not visible to this audit."
        ], "not_detected"),
        "PRIVATE_DNS_RESOLVER": (("high", "high"), [
            "A private resolver address does not establish whether upstream DNS is encrypted."
        ], "observed"),
        "NON_PRIVATE_DNS_RESOLVER": (("high", "high"), [
            "A public resolver address does not establish resolver identity or transport encryption."
        ], "observed"),
        "DNS_RESPONSE_REWRITE_SUSPECTED": (("high", "moderate"), [
            "Unexpected private answers were observed for selected probe names.",
            "The observation does not identify the device, network segment, or party responsible.",
            "Managed and captive networks may intentionally return private addresses.",
        ], "suspected"),
        "DNS_RESPONSE_CHECK_INCONCLUSIVE": (("high", "low"), [
            "The available probe results were insufficient to classify DNS response behavior."
        ], "inconclusive"),
        "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED": (("high", "low"), [
            "Failure to verify DoT or DoH does not prove interception.",
            "This check does not establish the DNS transport used by every application.",
            "Other encrypted DNS services or endpoints may not have been tested.",
        ], "not_verified"),
        "PROXY_ENVIRONMENT_PRESENT": (("high", "moderate"), [
            "Environment variables do not prove that every application uses the configured proxy."
        ], "observed"),
        "NO_PROXY_ENVIRONMENT": (("high", "low"), [
            "Applications may use independent proxy settings or other routing mechanisms."
        ], "not_detected"),
        "TOR_SOCKS_REQUEST_VERIFIED": (("high", "high"), [
            "Only the explicitly tested request through the local SOCKS proxy was verified.",
            "This does not prove system-wide, browser, or other application traffic uses Tor.",
        ], "observed"),
        "TOR_STATUS_NOT_VERIFIED": (("high", "not_assessed"), [
            "System-wide and browser traffic routing was not established.",
            "A verified SOCKS request, if present, applies only to that request.",
        ], "not_verified"),
    }

    standardized = []
    for finding in findings:
        confidence, limitations, status = profiles.get(
            finding["code"],
            (("unknown", "not_assessed"),
             ["No confidence profile is defined for this finding."],
             "inconclusive"),
        )
        standardized.append(
            _make_finding(finding, confidence, limitations, status)
        )

    standardized.extend(
        analyze_traffic_routing(network_info.get('traffic_routing', {}))
    )
    standardized.extend(
        analyze_firewall(
            network_info.get('traffic_routing', {}).get('firewall', {})
        )
    )

    return standardized
