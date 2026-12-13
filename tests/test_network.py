import json

from kpm.modules import network


def test_get_interfaces(monkeypatch):
    sample = [{
        "ifname": "wlan0",
        "operstate": "UP",
        "address": "00:11:22:33:44:55",
        "addr_info": [{
            "family": "inet",
            "local": "192.168.1.10",
            "prefixlen": 24,
        }],
    }]

    monkeypatch.setattr(
        network,
        "_run_json_command",
        lambda args: sample,
    )

    result = network.get_interfaces()

    assert result[0]["name"] == "wlan0"
    assert result[0]["state"] == "UP"
    assert result[0]["addresses"][0]["address"] == "192.168.1.10"


def test_get_default_routes(monkeypatch):
    sample = [{
        "dev": "wlan0",
        "gateway": "192.168.1.1",
        "metric": 100,
        "protocol": "dhcp",
    }]

    monkeypatch.setattr(
        network,
        "_run_json_command",
        lambda args: sample,
    )

    result = network.get_default_routes()

    assert result[0]["interface"] == "wlan0"
    assert result[0]["gateway"] == "192.168.1.1"


def test_get_dns_servers(monkeypatch):
    monkeypatch.setattr(
        network,
        "_run_command",
        lambda args: "Global: 1.1.1.1 8.8.8.8\n",
    )

    result = network.get_dns_servers()

    assert result["source"] == "resolvectl"
    assert result["servers"] == ["1.1.1.1", "8.8.8.8"]


def test_proxy_credentials_are_not_exposed(monkeypatch):
    monkeypatch.setenv(
        "HTTPS_PROXY",
        "socks5://secret-user:secret-password@127.0.0.1:9050",
    )

    result = network.get_proxy_status()

    proxy = next(
        item for item in result
        if item["variable"] == "HTTPS_PROXY"
    )

    assert proxy["host"] == "127.0.0.1"
    assert proxy["port"] == 9050

    serialized = json.dumps(result)

    assert "secret-user" not in serialized
    assert "secret-password" not in serialized


def test_network_info_has_expected_sections(monkeypatch):
    monkeypatch.setattr(network, "get_interfaces", lambda: [])
    monkeypatch.setattr(network, "get_default_routes", lambda: [])
    monkeypatch.setattr(
        network,
        "get_dns_servers",
        lambda: {"source": "test", "servers": []},
    )
    monkeypatch.setattr(network, "get_proxy_status", lambda: [])
    monkeypatch.setattr(network.tor_manager, "get_tor_status", lambda: {"status": "unknown"})

    result = network.get_network_info()

    assert "interfaces" in result
    assert "default_routes" in result
    assert "dns" in result
    assert "proxies" in result
