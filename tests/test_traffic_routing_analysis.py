from kpm.modules.traffic_routing_analysis import analyze_traffic_routing


def base_data():
    return {
        "routing_tables": {
            "ipv4": {"status": "observed", "routes": []},
            "ipv6": {"status": "observed", "routes": []},
        },
        "policy_rules": {
            "ipv4": {"status": "observed", "rules": [
                {"priority": 0, "table": "local"},
                {"priority": 32766, "table": "main"},
                {"priority": 32767, "table": "default"},
            ]},
            "ipv6": {"status": "observed", "rules": [
                {"priority": 0, "table": "local"},
                {"priority": 32766, "table": "main"},
                {"priority": 32767, "table": "default"},
            ]},
        },
        "tunnel_interfaces": {"status": "observed", "interfaces": []},
        "firewall": {
            "nftables": {
                "status": "observed",
                "indicators": {
                    "redirect": False, "tproxy": False, "dnat": False,
                    "packet_marking": False,
                },
            }
        },
    }


def codes(data):
    return {item["code"] for item in analyze_traffic_routing(data)}


def test_default_routes_detected_for_both_families():
    data = base_data()
    data["routing_tables"]["ipv4"]["routes"] = [
        {"destination": "default", "interface": "wlan0", "table": "main"}
    ]
    data["routing_tables"]["ipv6"]["routes"] = [
        {"destination": "::/0", "interface": "wg0", "table": "main"}
    ]

    findings = analyze_traffic_routing(data)
    finding = next(
        item for item in findings
        if item["code"] == "ROUTING_DEFAULT_PATHS_OBSERVED"
    )
    assert "ipv4" in finding["evidence"]
    assert "ipv6" in finding["evidence"]


def test_alternate_routing_table_detected():
    data = base_data()
    data["routing_tables"]["ipv4"]["routes"] = [
        {"destination": "default", "interface": "wg0", "table": "51820"}
    ]
    assert "ROUTING_ALTERNATE_TABLES_PRESENT" in codes(data)


def test_policy_rule_with_fwmark_detected():
    data = base_data()
    data["policy_rules"]["ipv4"]["rules"].append({
        "priority": 100, "table": "51820", "fwmark": "0x1",
    })
    assert "POLICY_ROUTING_RULES_PRESENT" in codes(data)


def test_tunnel_interface_is_detected_without_claiming_routing():
    data = base_data()
    data["tunnel_interfaces"]["interfaces"] = [
        {"name": "wg0", "kind": "wireguard", "state": "UP"}
    ]
    findings = analyze_traffic_routing(data)
    finding = next(
        item for item in findings
        if item["code"] == "TUNNEL_INTERFACES_DETECTED"
    )
    assert finding["status"] == "observed"
    assert "does not prove" in " ".join(finding["limitations"])


def test_firewall_redirection_indicators_detected():
    data = base_data()
    data["firewall"]["nftables"]["indicators"]["tproxy"] = True
    assert "FIREWALL_TRAFFIC_MANIPULATION_INDICATORS" in codes(data)


def test_masquerade_alone_is_not_classified_as_redirection():
    data = base_data()
    data["firewall"]["nftables"]["indicators"]["masquerade"] = True
    assert "FIREWALL_TRAFFIC_MANIPULATION_INDICATORS" not in codes(data)


def test_unavailable_data_is_reported():
    data = base_data()
    data["routing_tables"]["ipv6"]["status"] = "unavailable"
    data["firewall"]["iptables"] = {"status": "unavailable"}
    assert "TRAFFIC_ROUTING_DATA_INCOMPLETE" in codes(data)


def test_all_findings_follow_standard_schema():
    findings = analyze_traffic_routing(base_data())
    for item in findings:
        assert all(key in item for key in (
            "code", "severity", "title", "evidence", "explanation",
            "confidence", "limitations", "status",
        ))
        assert item["confidence"]["observation"] in {
            "high", "moderate", "low", "unknown", "not_assessed",
        }
        assert item["confidence"]["interpretation"] in {
            "high", "moderate", "low", "unknown", "not_assessed",
        }
        assert item["limitations"]


def test_standard_rules_with_source_all_are_not_custom_policy():
    data = base_data()
    for family in ("ipv4", "ipv6"):
        for rule in data["policy_rules"][family]["rules"]:
            rule["source"] = "all"
            rule["destination"] = None

    assert "POLICY_ROUTING_RULES_PRESENT" not in codes(data)
    assert "POLICY_ROUTING_STANDARD_RULES_ONLY" in codes(data)


def test_missing_route_destination_is_not_assumed_default():
    data = base_data()
    data["routing_tables"]["ipv4"]["routes"] = [
        {"interface": "wlan0", "table": "main"}
    ]
    assert "ROUTING_DEFAULT_PATHS_OBSERVED" not in codes(data)


def test_explicit_all_source_and_destination_are_not_selectors():
    data = base_data()
    data["policy_rules"]["ipv4"]["rules"] = [{
        "priority": 32766,
        "table": "main",
        "source": "all",
        "destination": "all",
    }]
    data["policy_rules"]["ipv6"]["rules"] = []

    assert "POLICY_ROUTING_RULES_PRESENT" not in codes(data)


def test_specific_source_selector_is_detected():
    data = base_data()
    data["policy_rules"]["ipv4"]["rules"].append({
        "priority": 100,
        "table": "100",
        "source": "192.168.1.0/24",
    })
    assert "POLICY_ROUTING_RULES_PRESENT" in codes(data)



def _add_lxc_firewall_rule(data, selector="iifname", interface="lxcbr0"):
    data["firewall"]["nftables"]["rules"] = [{
        "family": "inet", "table": "lxc", "chain": "input",
        "expressions": [{
            "match": {
                "op": "==",
                "left": {"meta": {"key": selector}},
                "right": interface,
            }
        }, {"accept": None}],
    }]


def test_firewall_interface_references_match_link_inventory():
    data = base_data()
    _add_lxc_firewall_rule(data)
    data["network_interfaces"] = {
        "status": "observed",
        "interfaces": [{"name": "lxcbr0", "kind": "bridge"}],
    }
    findings = analyze_traffic_routing(data)
    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_INTERFACE_REFERENCES_MATCHED"
    )
    assert finding["status"] == "observed"
    assert "lxcbr0" in finding["evidence"]


def test_firewall_interface_reference_not_found_is_inconclusive():
    data = base_data()
    _add_lxc_firewall_rule(data, selector="oifname")
    data["network_interfaces"] = {
        "status": "observed", "interfaces": [{"name": "wlan0"}],
    }
    findings = analyze_traffic_routing(data)
    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_INTERFACE_REFERENCES_NOT_FULLY_MATCHED"
    )
    assert finding["status"] == "inconclusive"
    assert "lxcbr0" in finding["evidence"]


def test_firewall_interface_reference_with_unavailable_inventory():
    data = base_data()
    _add_lxc_firewall_rule(data)
    data["network_interfaces"] = {
        "status": "unavailable", "interfaces": [],
    }
    findings = analyze_traffic_routing(data)
    assert "FIREWALL_INTERFACE_REFERENCES_INCONCLUSIVE" in {
        item["code"] for item in findings
    }


def test_firewall_rule_without_interface_selector_adds_no_correlation():
    data = base_data()
    data["firewall"]["nftables"]["rules"] = [{
        "family": "inet", "table": "filter", "chain": "input",
        "expressions": [{"accept": None}],
    }]
    data["network_interfaces"] = {
        "status": "observed", "interfaces": [{"name": "wlan0"}],
    }
    assert not any(
        item["code"].startswith("FIREWALL_INTERFACE_REFERENCES_")
        for item in analyze_traffic_routing(data)
    )
