from dataclasses import FrozenInstanceError

import pytest

from kpm.modules.tool_operations import (
    OPERATION_PROFILES,
    ToolOperationProfile,
    get_operation_profile,
    list_operation_profiles,
)
from kpm.modules.tool_models import ToolRisk


def test_operation_catalog_is_not_empty():
    assert len(OPERATION_PROFILES) == 12


def test_operation_ids_are_unique():
    ids = [p.operation_id for p in OPERATION_PROFILES.values()]
    assert len(ids) == len(set(ids))


def test_all_profiles_have_valid_risk():
    for profile in OPERATION_PROFILES.values():
        assert isinstance(profile.risk, ToolRisk)


def test_lookup_existing_profile():
    profile = get_operation_profile("nmap.discovery")
    assert profile is not None
    assert profile.tool_name == "nmap"


def test_lookup_unknown_profile():
    assert get_operation_profile("unknown.operation") is None


def test_filter_profiles_by_tool():
    profiles = list_operation_profiles("ip")
    assert len(profiles) == 1
    assert profiles[0].operation_id == "ip.inspect"


def test_list_all_profiles():
    assert len(list_operation_profiles()) == 12


def test_nmap_requires_target_authorization():
    profile = get_operation_profile("nmap.discovery")
    assert profile.requires_target_authorization is True


def test_tcpdump_root_requirement_is_explicit():
    profile = get_operation_profile("tcpdump.capture")
    assert profile.requires_root is True


def test_download_marks_local_state_change():
    profile = get_operation_profile("wget.download")
    assert profile.modifies_local_state is True


def test_network_interaction_is_separate_from_local_changes():
    profile = get_operation_profile("ip.inspect")
    assert profile.network_interaction is False
    assert profile.modifies_local_state is False


def test_profile_serialization():
    data = get_operation_profile("nmap.discovery").to_dict()
    assert data["risk"] == "high"
    assert data["requires_target_authorization"] is True
    assert isinstance(data["limitations"], list)


def test_profile_is_immutable():
    profile = get_operation_profile("curl.fetch")
    with pytest.raises(FrozenInstanceError):
        profile.tool_name = "wget"
