"""Define the immutable domain model for an EDRBench Run.

The models validate scientific identity, state, and cross-field invariants as a
single persistent contract. All accepted timestamps are normalized to UTC.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from edrbench.outcome_models import OutcomeClassification
from edrbench.run_types import RunValidity


def _normalize_utc(value: datetime) -> datetime:
    """Reject naive datetimes and normalize timezone-aware values to UTC."""

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Il datetime deve includere una timezone.")
    return value.astimezone(timezone.utc)


UtcDateTime = Annotated[datetime, AfterValidator(_normalize_utc)]
NonEmptyString = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9A-Fa-f]{64}$")]
RunId = Annotated[
    str,
    StringConstraints(pattern=r"^RUN-\d{8}T\d{6}\.\d{6}Z-[0-9A-Fa-f]{8}$"),
]
RUN_SCHEMA_VERSION = "1.1"


class StrictModel(BaseModel):
    """Base for immutable domain models that reject undeclared fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class RunKind(str, Enum):
    """Represents whether a Run is diagnostic or experimental."""

    DIAGNOSTIC = "DIAGNOSTIC"
    EXPERIMENT = "EXPERIMENT"


class ExperimentStage(str, Enum):
    """Represents the diagnostic stage or experimental tier assigned to a Run."""

    D0 = "D0"
    T0 = "T0"
    T1 = "T1"
    T2 = "T2"
    T3 = "T3"


class InfrastructureStatus(str, Enum):
    """Represents the result of experimental infrastructure evaluation."""

    NOT_EVALUATED = "NOT_EVALUATED"
    READY = "READY"
    FAILED = "FAILED"


class ExecutionStatus(str, Enum):
    """Represents the progress and result of sample execution."""

    NOT_STARTED = "NOT_STARTED"
    STARTED = "STARTED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    INTERRUPTED = "INTERRUPTED"


class DeploymentStatus(str, Enum):
    """Represents the framework-verified deployment state."""

    NOT_STARTED = "NOT_STARTED"
    FAILED = "FAILED"
    VERIFIED = "VERIFIED"


class DeploymentResult(str, Enum):
    """Represents the terminal result of deployment and integrity verification."""

    SOURCE_FILE_MISSING = "SOURCE_FILE_MISSING"
    LOCAL_HASH_FAILURE = "LOCAL_HASH_FAILURE"
    SOURCE_HASH_MISMATCH = "SOURCE_HASH_MISMATCH"
    CONFIGURATION_FAILURE = "CONFIGURATION_FAILURE"
    VMWARE_COPY_FAILURE = "VMWARE_COPY_FAILURE"
    WINRM_FAILURE = "WINRM_FAILURE"
    TARGET_FILE_MISSING = "TARGET_FILE_MISSING"
    TARGET_HASH_COLLECTION_FAILURE = "TARGET_HASH_COLLECTION_FAILURE"
    TARGET_HASH_MISMATCH = "TARGET_HASH_MISMATCH"
    PRIMITIVE_TIMEOUT = "PRIMITIVE_TIMEOUT"
    PRIMITIVE_CONTRACT_FAILURE = "PRIMITIVE_CONTRACT_FAILURE"
    VERIFIED = "VERIFIED"


class GroundTruthStatus(str, Enum):
    """Represents collection and confirmation of independent ground truth."""

    NOT_EVALUATED = "NOT_EVALUATED"
    CONFIRMED = "CONFIRMED"
    NOT_CONFIRMED = "NOT_CONFIRMED"
    COLLECTION_FAILED = "COLLECTION_FAILED"


class CallbackStatus(str, Enum):
    """Represents observation of the expected callback."""

    NOT_EVALUATED = "NOT_EVALUATED"
    RECEIVED = "RECEIVED"
    NOT_RECEIVED = "NOT_RECEIVED"
    COLLECTION_FAILED = "COLLECTION_FAILED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class LocalTelemetryStatus(str, Enum):
    """Represents the state of local telemetry collection."""

    NOT_EVALUATED = "NOT_EVALUATED"
    COLLECTED = "COLLECTED"
    COLLECTION_FAILED = "COLLECTION_FAILED"


class EdrTelemetryStatus(str, Enum):
    """Represents the state of EDR telemetry collection."""

    NOT_EVALUATED = "NOT_EVALUATED"
    COLLECTED = "COLLECTED"
    COLLECTION_FAILED = "COLLECTION_FAILED"


class DetectionStatus(str, Enum):
    """Represents detection, observed non-detection, or collection failure."""

    NOT_EVALUATED = "NOT_EVALUATED"
    DETECTED = "DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    COLLECTION_FAILED = "COLLECTION_FAILED"


class PreventionStatus(str, Enum):
    """Represents whether prevention was established, excluded, or indeterminate."""

    NOT_EVALUATED = "NOT_EVALUATED"
    PREVENTED = "PREVENTED"
    NOT_PREVENTED = "NOT_PREVENTED"
    INDETERMINATE = "INDETERMINATE"


class ArtifactStatus(str, Enum):
    """Represents the export and validation state of Run artifacts."""

    NOT_EVALUATED = "NOT_EVALUATED"
    EXPORTED = "EXPORTED"
    VALIDATED = "VALIDATED"
    FAILED = "FAILED"


class PostRevertStatus(str, Enum):
    """Represents the result of final post-revert validation."""

    NOT_EVALUATED = "NOT_EVALUATED"
    VALIDATED = "VALIDATED"
    FAILED = "FAILED"


class FrameworkIdentity(StrictModel):
    """Identifies the framework version and Git state used for a Run."""

    git_commit: NonEmptyString
    git_dirty: bool
    framework_version: NonEmptyString


class ExperimentIdentity(StrictModel):
    """Identifies the experiment, technique, variant, Run kind, and stage."""

    experiment_id: NonEmptyString
    technique_id: NonEmptyString
    mitre_id: NonEmptyString | None = None
    run_kind: RunKind
    stage: ExperimentStage
    variant: NonEmptyString
    sample_id: NonEmptyString | None = None
    qualifying_wazuh_rule_ids: tuple[NonEmptyString, ...] = ()

    @model_validator(mode="after")
    def validate_kind_and_stage(self) -> Self:
        """Enforce Run-kind, stage, MITRE identity, and rule-ID invariants."""

        if self.stage is ExperimentStage.D0 and self.run_kind is not RunKind.DIAGNOSTIC:
            raise ValueError("D0 richiede RunKind.DIAGNOSTIC.")
        if self.stage is not ExperimentStage.D0 and self.run_kind is not RunKind.EXPERIMENT:
            raise ValueError("T0-T3 richiedono RunKind.EXPERIMENT.")
        if self.stage is not ExperimentStage.D0 and self.mitre_id is None:
            raise ValueError("T0-T3 richiedono mitre_id valorizzato.")
        if len(set(self.qualifying_wazuh_rule_ids)) != len(
            self.qualifying_wazuh_rule_ids
        ):
            raise ValueError("Gli ID delle regole Wazuh qualificanti devono essere univoci.")
        return self


class BenignMemoryExperimentIdentity(StrictModel):
    """Preserve normalized T0-M identity with explicit scientific-schema provenance."""

    scientific_schema_version: Literal["1.3", "1.4"]
    experiment_id: NonEmptyString
    technique_id: Literal["PATH-A-T0-M"]
    mitre_id: None
    run_kind: Literal[RunKind.EXPERIMENT]
    stage: Literal[ExperimentStage.T0]
    variant: NonEmptyString
    sample_id: NonEmptyString
    family_id: Literal["PATH-A-T0-M"]
    scientific_role: Literal["BENIGN_MEMORY_CONTROL"]
    qualifying_wazuh_rule_ids: tuple[()]


class SampleIdentity(StrictModel):
    """Identifies the executed sample and its verifiable build identity."""

    sample_id: NonEmptyString
    filename: NonEmptyString
    version: NonEmptyString | None = None
    build_id: NonEmptyString | None = None
    sha256: Sha256
    source_revision: NonEmptyString | None = None


class BaselineIdentity(StrictModel):
    """Binds a Run to its VM, snapshot, and baseline manifest."""

    baseline_id: NonEmptyString
    vm_name: NonEmptyString
    snapshot_name: NonEmptyString
    baseline_manifest_sha256: Sha256


class EdrIdentity(StrictModel):
    """Identifies the EDR product, components, agent, and observed configuration."""

    product: NonEmptyString
    server_version: NonEmptyString
    agent_version: NonEmptyString
    agent_id: NonEmptyString
    relevant_configuration_hash: Sha256


class RunTimeline(StrictModel):
    """Represents recorded UTC timestamps for Run lifecycle events."""

    readiness_completed_at: UtcDateTime | None = None
    t_execution_start: UtcDateTime | None = None
    t_technique_activation: UtcDateTime | None = None
    execution_ended_at: UtcDateTime | None = None
    observation_window_ended_at: UtcDateTime | None = None
    collection_completed_at: UtcDateTime | None = None
    run_closed_at: UtcDateTime | None = None


class RunStatuses(StrictModel):
    """Groups independent Run states with explicit pre-execution defaults."""

    infrastructure_status: InfrastructureStatus = InfrastructureStatus.NOT_EVALUATED
    deployment_status: DeploymentStatus = DeploymentStatus.NOT_STARTED
    execution_status: ExecutionStatus = ExecutionStatus.NOT_STARTED
    ground_truth_status: GroundTruthStatus = GroundTruthStatus.NOT_EVALUATED
    callback_status: CallbackStatus = CallbackStatus.NOT_EVALUATED
    local_telemetry_status: LocalTelemetryStatus = LocalTelemetryStatus.NOT_EVALUATED
    edr_telemetry_status: EdrTelemetryStatus = EdrTelemetryStatus.NOT_EVALUATED
    detection_status: DetectionStatus = DetectionStatus.NOT_EVALUATED
    prevention_status: PreventionStatus = PreventionStatus.NOT_EVALUATED
    artifact_status: ArtifactStatus = ArtifactStatus.NOT_EVALUATED
    post_revert_status: PostRevertStatus = PostRevertStatus.NOT_EVALUATED
    run_validity: RunValidity = RunValidity.PENDING


class RunFailure(StrictModel):
    """Represents a structured failure attributed to a Run phase."""

    timestamp: UtcDateTime
    phase: NonEmptyString
    category: NonEmptyString
    code: NonEmptyString
    message: NonEmptyString


class DeploymentEvidence(StrictModel):
    """Records deployment hashes and the integrity-verification result."""

    source_path: NonEmptyString
    destination_path: NonEmptyString
    authoritative_sha256: Sha256
    host_sha256: Sha256 | None = None
    target_sha256: Sha256 | None = None
    result: DeploymentResult
    checked_at_utc: UtcDateTime
    failure_reason: NonEmptyString | None = None

    @model_validator(mode="after")
    def validate_result_evidence(self) -> Self:
        """Require three-way digest equality for success and diagnostics for failure."""

        if self.result is DeploymentResult.VERIFIED:
            if self.host_sha256 is None:
                raise ValueError("VERIFIED richiede host_sha256.")
            if self.target_sha256 is None:
                raise ValueError("VERIFIED richiede target_sha256.")
            digests = {
                self.authoritative_sha256.lower(),
                self.host_sha256.lower(),
                self.target_sha256.lower(),
            }
            if len(digests) != 1:
                raise ValueError("VERIFIED richiede SHA256 autorevole, Host e Target coincidenti.")
            if self.failure_reason is not None:
                raise ValueError("VERIFIED non ammette failure_reason.")
        elif self.failure_reason is None:
            raise ValueError("Un deployment fallito richiede failure_reason.")
        return self


class Run(StrictModel):
    """Represents a complete, immutable, and losslessly serializable Run.

    Scientific identities, the timeline, statuses, and failures are validated as
    one aggregate. Each transition therefore creates a new coherent instance.
    """

    schema_version: NonEmptyString
    run_id: RunId
    created_at_utc: UtcDateTime
    framework: FrameworkIdentity
    experiment: ExperimentIdentity | BenignMemoryExperimentIdentity
    sample: SampleIdentity
    baseline: BaselineIdentity
    edr: EdrIdentity
    timeline: RunTimeline = Field(default_factory=RunTimeline)
    statuses: RunStatuses = Field(default_factory=RunStatuses)
    deployment: DeploymentEvidence | None = None
    preventor: NonEmptyString | None = None
    failures: tuple[RunFailure, ...] = Field(default_factory=tuple)
    classification: OutcomeClassification | None = None

    @model_validator(mode="after")
    def validate_cross_field_invariants(self) -> Self:
        """Enforce deployment, prevention, validity, classification, and failure invariants."""

        if (
            isinstance(self.experiment, BenignMemoryExperimentIdentity)
            and self.experiment.sample_id != self.sample.sample_id
        ):
            raise ValueError("experiment.sample_id deve coincidere con sample.sample_id.")
        deployment_status = self.statuses.deployment_status
        if (
            self.deployment is not None
            and self.deployment.authoritative_sha256.lower() != self.sample.sha256.lower()
        ):
            raise ValueError("Lo SHA256 autorevole del deployment deve coincidere con il sample.")
        if deployment_status is DeploymentStatus.NOT_STARTED and self.deployment is not None:
            raise ValueError("NOT_STARTED richiede deployment assente.")
        if deployment_status is DeploymentStatus.VERIFIED and (
            self.deployment is None or self.deployment.result is not DeploymentResult.VERIFIED
        ):
            raise ValueError("DeploymentStatus.VERIFIED richiede evidence VERIFIED.")
        if deployment_status is DeploymentStatus.FAILED and (
            self.deployment is None or self.deployment.result is DeploymentResult.VERIFIED
        ):
            raise ValueError("DeploymentStatus.FAILED richiede evidence di failure.")
        if (
            self.statuses.execution_status is not ExecutionStatus.NOT_STARTED
            and deployment_status is not DeploymentStatus.VERIFIED
        ):
            raise ValueError("L'esecuzione richiede un deployment verificato.")

        prevention = self.statuses.prevention_status
        if prevention is PreventionStatus.PREVENTED and self.preventor is None:
            raise ValueError("PREVENTED richiede un preventor valorizzato.")
        if prevention is not PreventionStatus.PREVENTED and self.preventor is not None:
            raise ValueError("preventor deve essere None quando lo stato non è PREVENTED.")
        if self.statuses.run_validity is RunValidity.INVALID and not self.failures:
            raise ValueError("Una Run INVALID deve contenere almeno una failure.")
        if (
            self.classification is not None
            and self.classification.run_validity is not self.statuses.run_validity
        ):
            raise ValueError(
                "classification.run_validity deve coincidere con statuses.run_validity."
            )
        return self
