from kpm.modules.firewall_analysis import analyze_firewall


def test_ruleset_structure_is_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 2,
            "chain_count": 3,
            "rule_count": 7,
            "chains": [],
        }
    })
    assert findings[0]["code"] == "FIREWALL_RULESET_DETAILS_OBSERVED"
    assert "rules=7" in findings[0]["evidence"]


def test_base_chain_hook_and_policy_are_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 0,
            "chains": [{
                "family": "inet",
                "table": "filter",
                "name": "input",
                "hook": "input",
                "policy": "drop",
            }],
        }
    })
    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_BASE_CHAIN_POLICIES_OBSERVED"
    )
    assert "hook=input" in finding["evidence"]
    assert "policy=drop" in finding["evidence"]
    assert "not the result for every packet" in finding["explanation"]


def test_unavailable_backends_create_no_observed_findings():
    findings = analyze_firewall({
        "nftables": {"status": "unavailable"},
        "iptables": {"status": "unavailable"},
    })
    assert findings == []


def test_malformed_backend_entries_are_ignored():
    assert analyze_firewall({
        "nftables": None,
        "collection": {},
    }) == []


def test_nftables_accept_and_masquerade_actions_are_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 2,
            "rule_count": 2,
            "chains": [],
            "rules": [
                {
                    "family": "inet",
                    "table": "lxc",
                    "chain": "input",
                    "expressions": [{"accept": None}],
                },
                {
                    "family": "ip",
                    "table": "lxc",
                    "chain": "postrouting",
                    "expressions": [{"masquerade": None}],
                },
            ],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_RULE_ACTIONS_OBSERVED"
    )
    assert "inet/lxc/input: accept" in finding["evidence"]
    assert "ip/lxc/postrouting: masquerade" in finding["evidence"]


def test_rule_actions_do_not_create_findings_when_absent():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "inet",
                "table": "filter",
                "chain": "input",
                "expressions": [{"counter": {"packets": 10}}],
            }],
        }
    })
    assert not any(
        item["code"] == "FIREWALL_RULE_ACTIONS_OBSERVED"
        for item in findings
    )



def test_nftables_match_conditions_are_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "inet",
                "table": "lxc",
                "chain": "input",
                "expressions": [
                    {
                        "match": {
                            "op": "==",
                            "left": {"meta": {"key": "iifname"}},
                            "right": "lxcbr0",
                        }
                    },
                    {
                        "match": {
                            "op": "==",
                            "left": {
                                "payload": {
                                    "protocol": "udp",
                                    "field": "dport",
                                }
                            },
                            "right": {"set": [53, 67]},
                        }
                    },
                ],
            }],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_RULE_MATCH_CONDITIONS_OBSERVED"
    )
    assert 'iifname == "lxcbr0"' in finding["evidence"]
    assert "udp.dport == {53, 67}" in finding["evidence"]


def test_nftables_address_prefix_condition_is_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "ip",
                "table": "lxc",
                "chain": "postrouting",
                "expressions": [{
                    "match": {
                        "op": "==",
                        "left": {
                            "payload": {
                                "protocol": "ip",
                                "field": "saddr",
                            }
                        },
                        "right": {
                            "prefix": {
                                "addr": "10.0.3.0",
                                "len": 24,
                            }
                        },
                    }
                }],
            }],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_RULE_MATCH_CONDITIONS_OBSERVED"
    )
    assert "ip.saddr == 10.0.3.0/24" in finding["evidence"]


def test_rules_without_supported_match_conditions_are_ignored():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "inet",
                "table": "filter",
                "chain": "input",
                "expressions": [{"counter": {"packets": 10}}],
            }],
        }
    })

    assert not any(
        item["code"] == "FIREWALL_RULE_MATCH_CONDITIONS_OBSERVED"
        for item in findings
    )



def test_individual_rules_keep_conditions_actions_and_counters_together():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "inet",
                "table": "lxc",
                "chain": "input",
                "expressions": [
                    {
                        "match": {
                            "op": "==",
                            "left": {"meta": {"key": "iifname"}},
                            "right": "lxcbr0",
                        }
                    },
                    {
                        "match": {
                            "op": "==",
                            "left": {
                                "payload": {
                                    "protocol": "udp",
                                    "field": "dport",
                                }
                            },
                            "right": {"set": [53, 67]},
                        }
                    },
                    {"counter": {"packets": 83, "bytes": 10947}},
                    {"accept": None},
                ],
            }],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_INDIVIDUAL_RULES_OBSERVED"
    )

    evidence = finding["evidence"]
    assert "rule#1" in evidence
    assert 'iifname == "lxcbr0"' in evidence
    assert "udp.dport == {53, 67}" in evidence
    assert "actions=accept" in evidence
    assert "counter_packets=83" in evidence
    assert "counter_bytes=10947" in evidence


def test_individual_rule_without_counter_is_still_reported():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 1,
            "chains": [],
            "rules": [{
                "family": "ip",
                "table": "filter",
                "chain": "input",
                "expressions": [{"drop": None}],
            }],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_INDIVIDUAL_RULES_OBSERVED"
    )
    assert "actions=drop" in finding["evidence"]
    assert "counter_packets=" not in finding["evidence"]


def test_individual_rule_order_is_preserved():
    findings = analyze_firewall({
        "nftables": {
            "status": "observed",
            "table_count": 1,
            "chain_count": 1,
            "rule_count": 2,
            "chains": [],
            "rules": [
                {"family": "ip", "table": "filter", "chain": "input",
                 "expressions": [{"accept": None}]},
                {"family": "ip", "table": "filter", "chain": "input",
                 "expressions": [{"drop": None}]},
            ],
        }
    })

    finding = next(
        item for item in findings
        if item["code"] == "FIREWALL_INDIVIDUAL_RULES_OBSERVED"
    )
    assert finding["evidence"].index("rule#1") < finding["evidence"].index("rule#2")
