from kpm.modules.network_analysis import analyze_network


def sample_network():
    return {
        "interfaces": [
            {
                "name": "wlan0",
                "addresses": [
                    {
                        "family": "inet",
                        "address": "192.168.1.20",
                    },
                    {
                        "family": "inet6",
                        "address": "fe80::1234",
                    },
                ],
            }
        ],
        "default_routes": [
            {
                "interface": "wlan0",
                "gateway": "192.168.1.1",
            }
        ],
        "dns": {
            "source": "resolvectl",
            "servers": ["192.168.1.1"],
        },
        "proxies": [],
    }


def test_private_dns_is_not_classified_as_leak():
    findings = analyze_network(sample_network())

    dns_finding = next(
        item for item in findings
        if item["code"] == "PRIVATE_DNS_RESOLVER"
    )

    assert dns_finding["severity"] == "INFO"
    assert "leak" not in dns_finding["title"].lower()


def test_no_default_route_is_detected():
    data = sample_network()
    data["default_routes"] = []

    findings = analyze_network(data)

    assert any(
        item["code"] == "NO_DEFAULT_ROUTE"
        and item["severity"] == "MEDIUM"
        for item in findings
    )


def test_global_ipv6_is_detected():
    data = sample_network()
    data["interfaces"][0]["addresses"].append({
        "family": "inet6",
        "address": "2001:4860:4860::8888",
    })

    findings = analyze_network(data)

    assert any(
        item["code"] == "GLOBAL_IPV6_PRESENT"
        for item in findings
    )


def test_link_local_ipv6_is_not_global_ipv6():
    findings = analyze_network(sample_network())

    assert any(
        item["code"] == "NO_GLOBAL_IPV6_DETECTED"
        for item in findings
    )


def test_proxy_environment_is_detected():
    data = sample_network()
    data["proxies"] = [{
        "variable": "ALL_PROXY",
        "configured": True,
    }]

    findings = analyze_network(data)

    assert any(
        item["code"] == "PROXY_ENVIRONMENT_PRESENT"
        for item in findings
    )


def test_tor_is_never_claimed_as_verified():
    findings = analyze_network(sample_network())

    tor_finding = next(
        item for item in findings
        if item["code"] == "TOR_STATUS_NOT_VERIFIED"
    )

    assert tor_finding["severity"] == "INFO"

def test_public_dns_address_is_not_claimed_to_be_unsafe():
    data = sample_network()
    data["dns"]["servers"] = ["1.1.1.1", "1.0.0.1"]

    findings = analyze_network(data)
    finding = next(
        item for item in findings
        if item["code"] == "NON_PRIVATE_DNS_RESOLVER"
    )

    assert finding["severity"] == "INFO"
    assert finding["title"] == "Non-private DNS address detected"
    assert "unsafe" not in finding["title"].lower()
    assert "encrypted" in finding["explanation"]


def test_private_dns_classification_remains_unchanged():
    data = sample_network()
    data["dns"]["servers"] = ["192.168.1.1"]

    findings = analyze_network(data)

    assert any(
        item["code"] == "PRIVATE_DNS_RESOLVER"
        for item in findings
    )
    assert not any(
        item["code"] == "NON_PRIVATE_DNS_RESOLVER"
        for item in findings
    )



def test_every_finding_has_confidence_and_limitations():
    findings = analyze_network(sample_network())

    assert findings
    for finding in findings:
        confidence = finding["confidence"]
        assert confidence["observation"] in {
            "high", "moderate", "low", "unknown"
        }
        assert confidence["interpretation"] in {
            "high", "moderate", "low", "not_assessed"
        }
        assert isinstance(finding["limitations"], list)
        assert finding["limitations"]


def test_dns_rewrite_confidence_separates_observation_from_interpretation():
    data = sample_network()
    data["dns_integrity"] = {
        "summary": {
            "unexpected_private_answers": [
                {"name": "dns.google", "addresses": ["10.10.34.35"]}
            ],
            "verified_dot": 0,
            "verified_doh": 0,
            "dns_response_classifications": {
                "normal_response_observed": 0,
                "suspected_rewrite": 3,
                "inconclusive": 0,
            },
            "encrypted_transport_classifications": {
                "dot_and_doh_verified": 0,
                "dot_verified": 0,
                "doh_verified": 0,
                "neither_verified": 3,
            },
        }
    }

    findings = analyze_network(data)
    rewrite = next(
        item for item in findings
        if item["code"] == "DNS_RESPONSE_REWRITE_SUSPECTED"
    )
    transport = next(
        item for item in findings
        if item["code"] == "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED"
    )

    assert rewrite["confidence"] == {
        "observation": "high",
        "interpretation": "moderate",
    }
    assert any("does not identify" in item for item in rewrite["limitations"])

    assert transport["confidence"] == {
        "observation": "high",
        "interpretation": "low",
    }
    assert any("does not prove interception" in item for item in transport["limitations"])


def test_tor_status_is_explicitly_not_assessed():
    findings = analyze_network(sample_network())
    tor = next(
        item for item in findings
        if item["code"] == "TOR_STATUS_NOT_VERIFIED"
    )

    assert tor["confidence"]["observation"] == "high"
    assert tor["confidence"]["interpretation"] == "not_assessed"


def test_all_findings_use_standard_metadata_schema():
    findings = analyze_network(sample_network())
    statuses = {
        "observed", "suspected", "not_detected",
        "not_verified", "inconclusive",
    }
    confidence_values = {
        "high", "moderate", "low", "unknown", "not_assessed",
    }

    for finding in findings:
        assert all(key in finding for key in (
            "code", "severity", "title", "evidence", "explanation",
            "confidence", "limitations", "status",
        ))
        assert finding["status"] in statuses
        assert finding["confidence"]["observation"] in confidence_values
        assert finding["confidence"]["interpretation"] in confidence_values
        assert isinstance(finding["limitations"], list)


def test_dns_integrity_findings_have_distinct_statuses():
    data = sample_network()
    data["dns_integrity"] = {
        "summary": {
            "unexpected_private_answers": [
                {"name": "dns.google", "addresses": ["10.10.34.35"]}
            ],
            "verified_dot": 0,
            "verified_doh": 0,
            "dns_response_classifications": {
                "normal_response_observed": 0,
                "suspected_rewrite": 3,
                "inconclusive": 0,
            },
            "encrypted_transport_classifications": {
                "dot_and_doh_verified": 0,
                "dot_verified": 0,
                "doh_verified": 0,
                "neither_verified": 3,
            },
        }
    }

    findings = {
        item["code"]: item for item in analyze_network(data)
    }
    assert findings["DNS_RESPONSE_REWRITE_SUSPECTED"]["status"] == "suspected"
    assert findings["DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED"]["status"] == "not_verified"
    assert "verified DoT: 0" in findings[
        "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED"
    ]["evidence"]
    assert "verified DoH: 0" in findings[
        "DNS_ENCRYPTED_TRANSPORT_NOT_VERIFIED"
    ]["evidence"]


def test_verified_tor_socks_request_has_scoped_finding():
    data = sample_network()
    data["tor_test"] = {
        "status": "verified",
        "verified": True,
        "is_tor": True,
        "exit_ip": "185.220.101.31",
    }

    findings = analyze_network(data)
    verified = next(
        item for item in findings
        if item["code"] == "TOR_SOCKS_REQUEST_VERIFIED"
    )
    routing = next(
        item for item in findings
        if item["code"] == "TOR_STATUS_NOT_VERIFIED"
    )

    assert verified["status"] == "observed"
    assert verified["confidence"] == {
        "observation": "high",
        "interpretation": "high",
    }
    assert "one request" in verified["explanation"].lower()
    assert "system-wide" in verified["limitations"][1].lower()
    assert routing["status"] == "not_verified"
    assert "system-wide" in routing["explanation"].lower()


def test_unverified_tor_socks_request_does_not_add_verified_finding():
    data = sample_network()
    data["tor_test"] = {
        "status": "failed",
        "verified": False,
        "is_tor": False,
    }

    findings = analyze_network(data)
    codes = {item["code"] for item in findings}

    assert "TOR_SOCKS_REQUEST_VERIFIED" not in codes
    assert "TOR_STATUS_NOT_VERIFIED" in codes


def test_missing_tor_test_keeps_existing_unverified_finding():
    findings = analyze_network(sample_network())
    codes = {item["code"] for item in findings}

    assert "TOR_SOCKS_REQUEST_VERIFIED" not in codes
    assert "TOR_STATUS_NOT_VERIFIED" in codes


def test_traffic_routing_analysis_is_integrated():
    data = sample_network()
    data["traffic_routing"] = {
        "routing_tables": {
            "ipv4": {"status": "observed", "routes": [
                {"destination": "default", "interface": "wlan0", "table": "main"}
            ]},
            "ipv6": {"status": "observed", "routes": []},
        },
        "policy_rules": {
            "ipv4": {"status": "observed", "rules": []},
            "ipv6": {"status": "observed", "rules": []},
        },
        "tunnel_interfaces": {"status": "observed", "interfaces": []},
        "firewall": {},
    }
    findings = analyze_network(data)
    assert any(
        item["code"] == "ROUTING_DEFAULT_PATHS_OBSERVED"
        for item in findings
    )
