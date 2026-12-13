from kpm.modules import traffic_routing as routing


def test_policy_rules_are_normalized(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_json_command",
        lambda args: [{"priority": 100, "src": "all", "table": "main"}],
    )
    result = routing.get_policy_rules()
    assert result["ipv4"]["status"] == "observed"
    assert result["ipv6"]["status"] == "observed"
    assert result["ipv4"]["rules"][0]["priority"] == 100
    assert result["ipv4"]["rules"][0]["table"] == "main"


def test_unavailable_policy_rules_are_explicit(monkeypatch):
    monkeypatch.setattr(routing, "_json_command", lambda args: None)
    result = routing.get_policy_rules()
    assert result == {
        "ipv4": {"status": "unavailable", "rules": []},
        "ipv6": {"status": "unavailable", "rules": []},
    }


def test_routing_tables_are_collected(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_json_command",
        lambda args: [{
            "dst": "default",
            "gateway": "192.168.1.1",
            "dev": "wlan0",
            "table": "main",
        }],
    )
    result = routing.get_routing_tables()
    assert result["ipv4"]["status"] == "observed"
    assert result["ipv6"]["status"] == "observed"
    assert result["ipv4"]["routes"][0]["interface"] == "wlan0"
    assert result["ipv4"]["routes"][0]["gateway"] == "192.168.1.1"


def test_tunnel_interfaces_detected_by_name_and_kind(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_json_command",
        lambda args: [
            {"ifname": "wlan0", "operstate": "UP"},
            {"ifname": "wg0", "operstate": "UNKNOWN"},
            {
                "ifname": "custom0",
                "linkinfo": {"info_kind": "tun"},
            },
        ],
    )
    result = routing.get_tunnel_interfaces()
    names = {item["name"] for item in result["interfaces"]}
    assert names == {"wg0", "custom0"}


def test_firewall_summary_detects_redirection_markers():
    result = routing._summarize_firewall(
        "table ip test {\n chain output {\n"
        " ip daddr 1.2.3.4 redirect to :9040\n"
        " meta mark set 1\n"
        " }\n}",
        "nftables",
    )
    assert result["status"] == "observed"
    assert result["indicators"]["redirect"] is True
    assert result["indicators"]["packet_marking"] is True


def test_firewall_summary_detects_lxc_masquerade():
    result = routing._summarize_firewall(
        "ip saddr 10.0.3.0/24 masquerade", "nftables"
    )
    assert result["indicators"]["masquerade"] is True
    assert result["indicators"]["tproxy"] is False


def test_traffic_routing_result_has_all_sections(monkeypatch):
    monkeypatch.setattr(
        routing, "get_routing_tables",
        lambda: {"status": "observed", "routes": []},
    )
    monkeypatch.setattr(
        routing, "get_policy_rules",
        lambda: {"status": "observed", "rules": []},
    )
    monkeypatch.setattr(
        routing, "get_tunnel_interfaces",
        lambda: {"status": "observed", "interfaces": []},
    )
    monkeypatch.setattr(routing, "get_firewall_status", lambda: {})
    result = routing.get_traffic_routing_info()
    assert {
        "routing_tables", "policy_rules", "tunnel_interfaces",
        "firewall", "limitations",
    } <= result.keys()


def test_policy_rules_collect_ipv4_and_ipv6(monkeypatch):
    calls = []

    def fake(args):
        calls.append(args)
        if "-4" in args:
            return [{"priority": 100, "table": "main"}]
        return [{"priority": 200, "table": "default"}]

    monkeypatch.setattr(routing, "_json_command", fake)
    result = routing.get_policy_rules()

    assert len(calls) == 2
    assert result["ipv4"]["rules"][0]["priority"] == 100
    assert result["ipv6"]["rules"][0]["priority"] == 200


def test_routing_tables_collect_ipv4_and_ipv6(monkeypatch):
    calls = []

    def fake(args):
        calls.append(args)
        if "-4" in args:
            return [{"dst": "default", "dev": "wlan0"}]
        return [{"dst": "fe80::/64", "dev": "wlan0"}]

    monkeypatch.setattr(routing, "_json_command", fake)
    result = routing.get_routing_tables()

    assert len(calls) == 2
    assert result["ipv4"]["routes"][0]["destination"] == "default"
    assert result["ipv6"]["routes"][0]["destination"] == "fe80::/64"


def test_ipv6_policy_failure_does_not_hide_ipv4(monkeypatch):
    def fake(args):
        if "-4" in args:
            return [{"priority": 100}]
        return None

    monkeypatch.setattr(routing, "_json_command", fake)
    result = routing.get_policy_rules()

    assert result["ipv4"]["status"] == "observed"
    assert result["ipv6"]["status"] == "unavailable"


def test_ipv6_route_failure_does_not_hide_ipv4(monkeypatch):
    def fake(args):
        if "-4" in args:
            return [{"dst": "default"}]
        return None

    monkeypatch.setattr(routing, "_json_command", fake)
    result = routing.get_routing_tables()

    assert result["ipv4"]["status"] == "observed"
    assert result["ipv6"]["status"] == "unavailable"


def test_firewall_permission_denied_is_classified(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_run",
        lambda args: {
            "available": True,
            "returncode": 1,
            "stdout": "",
            "stderr": "Operation not permitted",
        },
    )
    result = routing.get_firewall_status()
    assert result["nftables"]["reason"] == "permission_denied"
    assert result["iptables"]["reason"] == "permission_denied"


def test_firewall_missing_command_is_classified(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_run",
        lambda args: {
            "available": False,
            "stdout": "",
            "stderr": "command_not_found",
        },
    )
    result = routing.get_firewall_status()
    assert result["nftables"]["reason"] == "not_installed"


def test_firewall_timeout_is_classified(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_run",
        lambda args: {
            "available": True,
            "error": "TimeoutExpired",
            "stdout": "",
            "stderr": "command_timed_out",
        },
    )
    result = routing.get_firewall_status()
    assert result["nftables"]["reason"] == "timeout"


def test_firewall_other_failure_is_command_error(monkeypatch):
    monkeypatch.setattr(
        routing,
        "_run",
        lambda args: {
            "available": True,
            "returncode": 2,
            "stdout": "",
            "stderr": "invalid command option",
        },
    )
    result = routing.get_firewall_status()
    assert result["nftables"]["reason"] == "command_error"



def test_network_interfaces_are_collected(monkeypatch):
    monkeypatch.setattr(
        routing, "_json_command",
        lambda args: [
            {"ifname": "wlan0", "operstate": "UP"},
            {"ifname": "lxcbr0", "operstate": "UP",
             "linkinfo": {"info_kind": "bridge"}},
        ],
    )
    result = routing.get_network_interfaces()
    assert result["status"] == "observed"
    assert {item["name"] for item in result["interfaces"]} == {"wlan0", "lxcbr0"}
    bridge = next(item for item in result["interfaces"] if item["name"] == "lxcbr0")
    assert bridge["kind"] == "bridge"


def test_network_interfaces_unavailable_is_explicit(monkeypatch):
    monkeypatch.setattr(routing, "_json_command", lambda args: None)
    assert routing.get_network_interfaces() == {
        "status": "unavailable", "interfaces": [],
    }
