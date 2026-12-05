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
