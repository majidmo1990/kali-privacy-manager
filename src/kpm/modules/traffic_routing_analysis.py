def _finding(code, severity, title, evidence, explanation,
             observation, interpretation, status, limitations):
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "explanation": explanation,
        "confidence": {
            "observation": observation,
            "interpretation": interpretation,
        },
        "status": status,
        "limitations": limitations,
    }


def _family_data(section, family, key):
    if not isinstance(section, dict):
        return {"status": "unavailable", key: []}
    value = section.get(family)
    if not isinstance(value, dict):
        return {"status": "unavailable", key: []}
    items = value.get(key)
    if not isinstance(items, list):
        items = []
    return {"status": value.get("status", "unavailable"), key: items}



def _firewall_interface_references(firewall):
    # Extract explicit nftables meta iifname/oifname match selectors.
    references = []
    if not isinstance(firewall, dict):
        return references

    for backend, result in firewall.items():
        if backend == "collection" or not isinstance(result, dict):
            continue
        if result.get("status") != "observed":
            continue
        rules = result.get("rules", [])
        if not isinstance(rules, list):
            continue

        for index, rule in enumerate(rules, start=1):
            if not isinstance(rule, dict):
                continue
            expressions = rule.get("expressions")
            if not isinstance(expressions, list):
                continue

            def walk(value):
                if isinstance(value, list):
                    for child in value:
                        yield from walk(child)
                elif isinstance(value, dict):
                    match = value.get("match")
                    if isinstance(match, dict):
                        left = match.get("left")
                        right = match.get("right")
                        if isinstance(left, dict):
                            meta = left.get("meta")
                            if isinstance(meta, dict):
                                selector = meta.get("key")
                                if selector in ("iifname", "oifname"):
                                    if isinstance(right, str) and right:
                                        yield selector, right
                    for child in value.values():
                        if isinstance(child, (dict, list)):
                            yield from walk(child)

            seen = set()
            for selector, name in walk(expressions):
                if (selector, name) in seen:
                    continue
                seen.add((selector, name))
                references.append({
                    "backend": backend,
                    "rule_number": index,
                    "family": rule.get("family"),
                    "table": rule.get("table"),
                    "chain": rule.get("chain"),
                    "selector": selector,
                    "interface": name,
                })
    return references


def _analyze_firewall_interface_links(data):
    references = _firewall_interface_references(data.get("firewall", {}))
    if not references:
        return []

    section = data.get("network_interfaces")
    section_status = section.get("status") if isinstance(section, dict) else "unavailable"
    items = section.get("interfaces", []) if isinstance(section, dict) else []
    if not isinstance(items, list):
        items = []
    known = {
        item.get("name") for item in items
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }

    route_names = set()
    routes_section = data.get("routing_tables", {})
    if isinstance(routes_section, dict):
        for family in ("ipv4", "ipv6"):
            family_data = routes_section.get(family, {})
            routes = family_data.get("routes", []) if isinstance(family_data, dict) else []
            if isinstance(routes, list):
                route_names.update(
                    route.get("interface") for route in routes
                    if isinstance(route, dict) and route.get("interface")
                )

    tunnel_section = data.get("tunnel_interfaces", {})
    tunnel_items = tunnel_section.get("interfaces", []) if isinstance(tunnel_section, dict) else []
    tunnel_names = {
        item.get("name") for item in tunnel_items
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    } if isinstance(tunnel_items, list) else set()

    matched, missing = [], []
    for ref in references:
        name = ref["interface"]
        location = "/".join(
            str(ref.get(key) or "") for key in ("family", "table", "chain")
        ).strip("/")
        description = (
            f'{ref["backend"]} rule#{ref["rule_number"]} {location}: '
            f'{ref["selector"]}={name}'
        )
        if name in known:
            notes = []
            if name in route_names:
                notes.append("also present in collected routes")
            if name in tunnel_names:
                notes.append("also classified as tunnel-like")
            suffix = f" ({'; '.join(notes)})" if notes else ""
            matched.append(f"{description}: interface present{suffix}")
        else:
            missing.append(f"{description}: interface not found in collected links")

    if section_status != "observed":
        return [_finding(
            "FIREWALL_INTERFACE_REFERENCES_INCONCLUSIVE",
            "INFO",
            "Firewall interface references could not be fully correlated",
            "; ".join(matched + missing + [
                f"interface collection status={section_status or 'unavailable'}"
            ]),
            "Firewall rules reference interface names, but the system link "
            "inventory was unavailable or incomplete.",
            "high", "low", "inconclusive",
            [
                "No conclusion can be drawn about whether an unlisted interface exists.",
                "A configured interface reference does not prove that packets use it.",
                "Route and tunnel matches are configuration correlations, not live packet tracing.",
            ],
        )]

    if missing:
        return [_finding(
            "FIREWALL_INTERFACE_REFERENCES_NOT_FULLY_MATCHED",
            "INFO",
            "Some firewall interface references were not found",
            "; ".join(matched + missing),
            "Some interface names referenced by collected nftables rules "
            "were absent from the collected link inventory.",
            "high", "moderate", "inconclusive",
            [
                "The interface may have changed state between collections.",
                "Only explicitly parsed nftables iifname/oifname selectors are covered.",
                "A configured reference does not prove that packets use the interface.",
                "Route and tunnel matches are configuration correlations, not live packet tracing.",
            ],
        )]

    return [_finding(
        "FIREWALL_INTERFACE_REFERENCES_MATCHED",
        "INFO",
        "Firewall interface references matched to system links",
        "; ".join(matched),
        "Every explicitly parsed nftables input/output interface reference "
        "matched a name in the collected system link inventory.",
        "high", "moderate", "observed",
        [
            "A name match confirms interface presence, not packet traversal.",
            "Route and tunnel matches are configuration correlations, not live packet tracing.",
            "Only explicitly parsed nftables iifname/oifname selectors are covered.",
        ],
    )]


def analyze_traffic_routing(data):
    findings = []

    if not isinstance(data, dict):
        data = {}

    findings.extend(_analyze_firewall_interface_links(data))

    routing = data.get("routing_tables", {})
    policy = data.get("policy_rules", {})

    all_routes = []
    all_rules = []
    unavailable_families = []

    for family in ("ipv4", "ipv6"):
        route_data = _family_data(routing, family, "routes")
        rule_data = _family_data(policy, family, "rules")

        if route_data["status"] != "observed":
            unavailable_families.append(f"{family} routes")
        if rule_data["status"] != "observed":
            unavailable_families.append(f"{family} policy rules")

        all_routes.extend(
            (family, item) for item in route_data["routes"]
            if isinstance(item, dict)
        )
        all_rules.extend(
            (family, item) for item in rule_data["rules"]
            if isinstance(item, dict)
        )

    default_routes = [
        (family, route) for family, route in all_routes
        if route.get("destination") in (
            "default", "0.0.0.0/0", "::/0"
        )
    ]

    if default_routes:
        details = [
            f"{family}: {route.get('interface') or 'unknown'} "
            f"(table {route.get('table', 'main')})"
            for family, route in default_routes
        ]
        findings.append(_finding(
            "ROUTING_DEFAULT_PATHS_OBSERVED",
            "INFO",
            "Default routing paths observed",
            "; ".join(details),
            "Default routes were found in the collected routing tables. "
            "This identifies configured paths, not the actual path of "
            "every application or packet.",
            "high", "high", "observed",
            [
                "Route selection can depend on policy rules, metrics, "
                "source addresses, marks, and application behavior.",
                "This does not verify the external path taken by traffic.",
            ],
        ))
    elif not unavailable_families:
        findings.append(_finding(
            "ROUTING_NO_DEFAULT_PATH_OBSERVED",
            "INFO",
            "No default route found in collected routing tables",
            "No default route was returned for IPv4 or IPv6.",
            "No default route was visible in the collected tables. "
            "Connectivity may still exist through specific routes "
            "or mechanisms not covered by this audit.",
            "high", "moderate", "not_detected",
            ["Only the collected IPv4 and IPv6 route tables were checked."],
        ))

    alternate_routes = [
        (family, route) for family, route in all_routes
        if route.get("table") not in (None, "main", "local", "default")
    ]

    if alternate_routes:
        details = [
            f"{family}: table {route.get('table')} "
            f"via {route.get('interface') or 'unknown'}"
            for family, route in alternate_routes
        ]
        findings.append(_finding(
            "ROUTING_ALTERNATE_TABLES_PRESENT",
            "INFO",
            "Additional routing tables contain routes",
            "; ".join(details),
            "Routes exist outside the main, local, and default tables. "
            "These may be used by policy routing, VPN software, containers, "
            "or other network services.",
            "high", "moderate", "observed",
            [
                "The presence of an alternate table does not prove that "
                "traffic currently selects it.",
                "Table names and numbers alone do not identify their owner.",
            ],
        ))

    nonstandard_rules = []
    for family, rule in all_rules:
        priority = rule.get("priority")
        table = rule.get("table")
        fwmark = rule.get("fwmark")
        source = rule.get("source")
        destination = rule.get("destination")
        action = rule.get("action")

        standard_priority = priority in (0, 32766, 32767)
        has_selector = (
            bool(fwmark)
            or source not in (
                None, "", "all", "0.0.0.0/0", "::/0"
            )
            or destination not in (
                None, "", "all", "0.0.0.0/0", "::/0"
            )
        )
        alternate_table = table not in (None, "local", "main", "default")

        if not standard_priority or has_selector or alternate_table or action:
            nonstandard_rules.append((family, rule))

    if nonstandard_rules:
        details = []
        for family, rule in nonstandard_rules:
            parts = [family]
            if rule.get("priority") is not None:
                parts.append(f"priority={rule['priority']}")
            if rule.get("table") is not None:
                parts.append(f"table={rule['table']}")
            if rule.get("fwmark"):
                parts.append("fwmark present")
            if rule.get("source"):
                parts.append("source selector present")
            if rule.get("destination"):
                parts.append("destination selector present")
            if rule.get("action"):
                parts.append(f"action={rule['action']}")
            details.append(", ".join(parts))

        findings.append(_finding(
            "POLICY_ROUTING_RULES_PRESENT",
            "INFO",
            "Additional policy routing rules detected",
            "; ".join(details),
            "Non-default policy rules or selectors were observed. "
            "They can influence route selection, but their presence "
            "does not establish which applications use them.",
            "high", "moderate", "observed",
            [
                "Rule behavior depends on the referenced tables and "
                "the packet attributes at routing time.",
                "This audit does not trace live packets through the rules.",
            ],
        ))
    elif all_rules and not unavailable_families:
        findings.append(_finding(
            "POLICY_ROUTING_STANDARD_RULES_ONLY",
            "INFO",
            "Only standard policy routing rules detected",
            "No additional selectors or non-standard priorities were found.",
            "The collected policy rules did not show additional routing "
            "selectors. Other routing mechanisms may still exist.",
            "high", "moderate", "not_detected",
            ["Only rules returned by the local iproute2 commands were checked."],
        ))

    tunnels = data.get("tunnel_interfaces", {})
    if isinstance(tunnels, dict):
        tunnel_items = tunnels.get("interfaces", [])
        if isinstance(tunnel_items, list) and tunnel_items:
            names = [
                item.get("name", "unknown")
                for item in tunnel_items if isinstance(item, dict)
            ]
            findings.append(_finding(
                "TUNNEL_INTERFACES_DETECTED",
                "INFO",
                "Possible tunnel interfaces detected",
                ", ".join(names) or "Tunnel-like interface entries found.",
                "Interfaces matched known tunnel names or link types. "
                "This may indicate VPN, container, or other tunnel software.",
                "high", "moderate", "observed",
                [
                    "Name and link type matching does not prove that "
                    "the interface carries traffic.",
                    "Custom-named or unsupported tunnel interfaces may be missed.",
                ],
            ))
        elif tunnels.get("status") == "observed":
            findings.append(_finding(
                "NO_KNOWN_TUNNEL_INTERFACE_DETECTED",
                "INFO",
                "No known tunnel interface detected",
                "No interface matched the current tunnel detection rules.",
                "No known tunnel interface was detected. VPNs or proxies "
                "may operate without a recognizable tunnel interface.",
                "high", "low", "not_detected",
                ["Detection uses interface names and reported link types."],
            ))

    firewall = data.get("firewall", {})
    observed_backends = []
    unavailable_backends = []

    if isinstance(firewall, dict):
        for backend, result in firewall.items():
            if not isinstance(result, dict):
                continue
            if result.get("status") == "observed":
                observed_backends.append((backend, result))
            else:
                unavailable_backends.append(backend)

    indicator_labels = {
        "redirect": "Redirect",
        "tproxy": "TPROXY",
        "dnat": "DNAT",
        "packet_marking": "Packet Marking",
    }
    active_indicators = []
    for backend, result in observed_backends:
        indicators = result.get("indicators", {})
        if not isinstance(indicators, dict):
            continue
        for key, label in indicator_labels.items():
            if indicators.get(key) is True:
                active_indicators.append(f"{backend}: {label}")

    if active_indicators:
        findings.append(_finding(
            "FIREWALL_TRAFFIC_MANIPULATION_INDICATORS",
            "INFO",
            "Firewall traffic manipulation indicators detected",
            "; ".join(active_indicators),
            "Firewall rules contain indicators associated with traffic "
            "redirection, destination translation, transparent proxying, "
            "or packet marking. These mechanisms may be used for legitimate "
            "networking, containers, VPNs, or proxy routing.",
            "high", "moderate", "observed",
            [
                "Indicators do not prove that a particular packet matches "
                "the rule.",
                "The complete packet path and rule evaluation order were "
                "not established.",
                "These indicators do not identify the software or party "
                "responsible.",
            ],
        ))
    elif observed_backends:
        findings.append(_finding(
            "NO_FIREWALL_REDIRECTION_INDICATORS_DETECTED",
            "INFO",
            "No selected firewall redirection indicators detected",
            "No Redirect, TPROXY, DNAT, or packet-marking indicators "
            "were found in the available summaries.",
            "The selected indicators were not detected in the firewall "
            "output that was available to this audit.",
            "high", "low", "not_detected",
            [
                "Other firewall mechanisms may still affect traffic.",
                "Unavailable backends and rules not visible to the audit "
                "are not covered.",
            ],
        ))

    if unavailable_families or unavailable_backends:
        missing = unavailable_families + [
            f"{name} firewall" for name in unavailable_backends
        ]
        findings.append(_finding(
            "TRAFFIC_ROUTING_DATA_INCOMPLETE",
            "INFO",
            "Traffic routing audit data is incomplete",
            ", ".join(missing),
            "Some routing or firewall information could not be collected. "
            "Conclusions based on the available data may therefore be incomplete.",
            "high", "high", "inconclusive",
            [
                "Missing data may result from unavailable commands, "
                "permissions, or unsupported system configuration."
            ],
        ))

    return findings
