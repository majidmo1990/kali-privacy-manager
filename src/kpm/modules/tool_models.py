from dataclasses import asdict, dataclass
from enum import StrEnum


class ToolRisk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class ToolStatus(StrEnum):
    AVAILABLE = "available"
    MISSING = "missing"
    NOT_EXECUTABLE = "not_executable"
    NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True, slots=True)
class ToolInfo:
    name: str
    executable: str | None
    status: ToolStatus
    risk: ToolRisk = ToolRisk.UNKNOWN
    category: str = "unknown"
    description: str = ""
    read_only: bool | None = None
    requires_root: bool | None = None
    network_required: bool | None = None
    capabilities: tuple[str, ...] = ()
    privilege_profile: str = "unknown"
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        result = asdict(self)
        result["status"] = self.status.value
        result["risk"] = self.risk.value
        result["limitations"] = list(self.limitations)
        result["capabilities"] = list(self.capabilities)
        return result
