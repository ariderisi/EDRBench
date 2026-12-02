"""Define persistent outcome-classification types without storage dependencies.

Execution, callback, detection, prevention, and Run validity remain separate.
Missing or unreliable evidence is represented explicitly rather than inferred as
prevention or successful evasion.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from edrbench.run_types import RunValidity


class ExecutionStatus(str, Enum):
    """Represents the terminal execution outcome supported by collected evidence."""

    COMPLETED = "COMPLETED"
    INTERRUPTED = "INTERRUPTED"
    CRASHED = "CRASHED"
    UNKNOWN = "UNKNOWN"


class CallbackStatus(str, Enum):
    """Represents callback observation relative to collector reliability."""

    RECEIVED = "RECEIVED"
    MISSING = "MISSING"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class DetectionStatus(str, Enum):
    """Represents correlated detection, observed non-detection, or unknown evidence."""

    DETECTED = "DETECTED"
    UNDETECTED = "UNDETECTED"
    UNKNOWN = "UNKNOWN"


class PreventionStatus(str, Enum):
    """Represents established prevention, non-prevention, or an undetermined result."""

    PREVENTED = "PREVENTED"
    NOT_PREVENTED = "NOT_PREVENTED"
    UNDETERMINED = "UNDETERMINED"


class Preventor(str, Enum):
    """Represents an explicitly attributed prevention source."""

    WAZUH = "WAZUH"
    WINDOWS_DEFENDER = "WINDOWS_DEFENDER"
    OTHER = "OTHER"
    N_A = "N_A"


class ClassificationConflict(str, Enum):
    """Represents terminal evidence contradicted by proven execution completion."""

    COMPLETION_OVERRIDES_PREVENTION = "COMPLETION_OVERRIDES_PREVENTION"
    COMPLETION_OVERRIDES_CRASH = "COMPLETION_OVERRIDES_CRASH"


@dataclass(frozen=True, slots=True)
class OutcomeClassification:
    """Represents the persistent dimensions of the final outcome classification.

    Execution, callback, detection, prevention, preventor attribution, validity,
    and conflicts remain distinct instead of being reduced to one result.
    """

    execution_status: ExecutionStatus
    callback_status: CallbackStatus
    detection_status: DetectionStatus
    prevention_status: PreventionStatus
    preventor: Preventor
    run_validity: RunValidity
    conflicts: tuple[ClassificationConflict, ...] = ()
