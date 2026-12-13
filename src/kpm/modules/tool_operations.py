from dataclasses import asdict, dataclass

from kpm.modules.tool_models import ToolRisk


@dataclass(frozen=True, slots=True)
class ToolOperationProfile:
    operation_id: str
    tool_name: str
    description: str
    risk: ToolRisk
    modifies_local_state: bool
    network_interaction: bool
    requires_root: bool | None = None
    requires_target_authorization: bool = False
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        result = asdict(self)
        result["risk"] = self.risk.value
        result["limitations"] = list(self.limitations)
        return result


_PROFILES = (
    ToolOperationProfile(
        "curl.fetch", "curl", "Fetch a remote resource.",
        ToolRisk.MEDIUM, False, True,
        requires_root=False,
    ),
    ToolOperationProfile(
        "wget.download", "wget", "Download a remote resource to local storage.",
        ToolRisk.MEDIUM, True, True,
        requires_root=False,
        limitations=("Writes downloaded data to local storage.",),
    ),
    ToolOperationProfile(
        "nmap.discovery", "nmap", "Perform network discovery.",
        ToolRisk.HIGH, False, True,
        requires_root=False,
        requires_target_authorization=True,
        limitations=(
            "Some scan types require elevated privileges.",
            "May generate traffic toward the target.",
        ),
    ),
    ToolOperationProfile(
        "tcpdump.capture", "tcpdump", "Capture packets from an interface.",
        ToolRisk.HIGH, True, True,
        requires_root=True,
        limitations=("May capture sensitive traffic; output may be written to disk.",),
    ),
    ToolOperationProfile(
        "tshark.analyze", "tshark", "Analyze an existing capture file.",
        ToolRisk.MEDIUM, False, False,
        requires_root=False,
    ),
    ToolOperationProfile(
        "ip.inspect", "ip", "Inspect interfaces and routing information.",
        ToolRisk.LOW, False, False,
        requires_root=False,
    ),
    ToolOperationProfile(
        "nmcli.inspect", "nmcli", "Inspect NetworkManager state.",
        ToolRisk.LOW, False, False,
        requires_root=False,
    ),
    ToolOperationProfile(
        "resolvectl.inspect", "resolvectl", "Inspect resolver state.",
        ToolRisk.LOW, False, False,
        requires_root=False,
    ),
    ToolOperationProfile(
        "nft.inspect", "nft", "Inspect nftables rules.",
        ToolRisk.LOW, False, False,
        requires_root=None,
        limitations=("Unprivileged inspection may expose only partial ruleset information.",),
    ),
    ToolOperationProfile(
        "iptables.inspect", "iptables", "Inspect iptables rules.",
        ToolRisk.LOW, False, False,
        requires_root=None,
        limitations=("Unprivileged inspection may be denied or incomplete.",),
    ),
    ToolOperationProfile(
        "macchanger.inspect", "macchanger", "Inspect interface MAC information.",
        ToolRisk.LOW, False, False,
        requires_root=False,
    ),
    ToolOperationProfile(
        "openssl.tls_inspect", "openssl", "Inspect a remote TLS endpoint.",
        ToolRisk.MEDIUM, False, True,
        requires_root=False,
    ),
)

OPERATION_PROFILES = {
    profile.operation_id: profile for profile in _PROFILES
}


def list_operation_profiles(tool_name: str | None = None):
    profiles = tuple(OPERATION_PROFILES.values())

    if tool_name is None:
        return profiles

    return tuple(
        profile for profile in profiles
        if profile.tool_name == tool_name
    )


def get_operation_profile(operation_id: str):
    return OPERATION_PROFILES.get(operation_id)
