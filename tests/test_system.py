import platform

from kpm.modules.system import get_system_info


def test_system_info_returns_expected_fields():
    info = get_system_info()

    assert info["os"]
    assert info["kernel"]
    assert info["architecture"]
    assert info["python"]
    assert info["is_root"] in (True, False)


def test_system_info_matches_current_python():
    info = get_system_info()

    assert info["python"] == platform.python_version()
    assert info["architecture"] == platform.machine()


def test_cpu_info_returns_model_and_logical_cores():
    from kpm.modules.system import get_cpu_info

    info = get_cpu_info()

    assert info["model"]
    assert isinstance(info["logical_cores"], int)
    assert info["logical_cores"] >= 0


def test_memory_info_returns_valid_values():
    from kpm.modules.system import get_memory_info

    info = get_memory_info()

    assert info["total_bytes"] > 0
    assert info["available_bytes"] >= 0
    assert info["used_bytes"] >= 0
    assert info["used_bytes"] + info["available_bytes"] == info["total_bytes"]


def test_storage_info_contains_only_device_partitions():
    from kpm.modules.system import get_storage_info

    partitions = get_storage_info()

    assert isinstance(partitions, list)

    for partition in partitions:
        assert partition["device"].startswith("/dev/")
        assert not partition["device"].startswith("/dev/loop")
        assert partition["total_bytes"] >= 0
        assert partition["used_bytes"] >= 0
        assert partition["free_bytes"] >= 0


def test_storage_status_threshold():
    from kpm.modules.system import get_storage_status

    assert get_storage_status(1000, 99) == {
        "free_percent": 9.9,
        "status": "warning",
    }
    assert get_storage_status(1000, 100) == {
        "free_percent": 10.0,
        "status": "ok",
    }
    assert get_storage_status(1000, 500)["status"] == "ok"
    assert get_storage_status(0, 0)["status"] == "ok"


def test_storage_info_includes_status_fields():
    from kpm.modules.system import get_storage_info

    for partition in get_storage_info():
        assert 0 <= partition["free_percent"] <= 100
        assert partition["status"] in ("ok", "warning")


def test_system_json_report_includes_storage_status():
    from kpm.reports.system_json import generate_system_report

    report = generate_system_report()

    for partition in report["data"]["storage"]:
        assert "free_percent" in partition
        assert partition["status"] in ("ok", "warning")


def test_resource_status_threshold():
    from kpm.modules.system import get_resource_status

    assert get_resource_status(1000, 99) == {
        "available_percent": 9.9,
        "status": "warning",
    }
    assert get_resource_status(1000, 100) == {
        "available_percent": 10.0,
        "status": "ok",
    }
    assert get_resource_status(1000, 500)["status"] == "ok"
    assert get_resource_status(0, 0)["status"] == "ok"


def test_memory_info_includes_status_fields():
    from kpm.modules.system import get_memory_info

    info = get_memory_info()

    assert 0 <= info["available_percent"] <= 100
    assert info["status"] in ("ok", "warning")


def test_system_report_includes_memory_status():
    from kpm.reports.system_json import generate_system_report

    memory = generate_system_report()["data"]["memory"]

    assert "available_percent" in memory
    assert memory["status"] in ("ok", "warning")
