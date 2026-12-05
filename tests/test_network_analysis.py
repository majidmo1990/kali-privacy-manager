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
