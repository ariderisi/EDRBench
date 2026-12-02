"""Verifica validazione, invarianti e immutabilità del Run Domain Model G14.2.

Dizionari fixture e patch di stato sono gli input; modelli immutabili e round trip
JSON costituiscono gli output. Le failure attese documentano confini tra identità,
deployment, execution, classificazione, validità scientifica e failure registrate.
"""

from __future__ import annotations

import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from pydantic import ValidationError

from edrbench.models import (
    BenignMemoryExperimentIdentity,
    DeploymentEvidence,
    DeploymentResult,
    DeploymentStatus,
    ExecutionStatus,
    ExperimentIdentity,
    ExperimentStage,
    PreventionStatus,
    Run,
    RunKind,
    RUN_SCHEMA_VERSION,
    RunValidity,
    SampleIdentity,
)
from edrbench.outcome_models import (
    CallbackStatus as ClassifiedCallbackStatus,
    ClassificationConflict,
    DetectionStatus as ClassifiedDetectionStatus,
    ExecutionStatus as ClassifiedExecutionStatus,
    OutcomeClassification,
    PreventionStatus as ClassifiedPreventionStatus,
    Preventor,
)


SHA256 = "a" * 64
OTHER_SHA256 = "b" * 64


def valid_run_data() -> dict[str, object]:
    """Restituisce dati minimi validi, riutilizzabili nelle prove del modello Run."""

    return {
        "schema_version": RUN_SCHEMA_VERSION,
        "run_id": "RUN-20260824T123456.123456Z-A1B2C3D4",
        "created_at_utc": "2026-08-24T12:34:56.123456Z",
        "framework": {
            "git_commit": "d3f6bf28580a7c32eb74becd43f2c23f66adf216",
            "git_dirty": False,
            "framework_version": "0.0.0",
        },
        "experiment": {
            "experiment_id": "EXP-001",
            "technique_id": "TECH-001",
            "mitre_id": "T1059.001",
            "run_kind": "EXPERIMENT",
            "stage": "T0",
            "variant": "control",
            "qualifying_wazuh_rule_ids": ["60001", "60002"],
        },
        "sample": {
            "sample_id": "SAMPLE-001",
            "filename": "sample.exe",
            "version": "1.0.0",
            "build_id": "BUILD-001",
            "sha256": SHA256,
        },
        "baseline": {
            "baseline_id": "EDRBENCH-WAZUH-BL-v002",
            "vm_name": "Windows Target v002",
            "snapshot_name": "EDRBENCH-WAZUH-BL-v002",
            "baseline_manifest_sha256": SHA256.upper(),
        },
        "edr": {
            "product": "Wazuh",
            "server_version": "4.14.7",
            "agent_version": "4.14.7",
            "agent_id": "001",
            "relevant_configuration_hash": SHA256,
        },
    }


def verified_deployment_data() -> dict[str, object]:
    """Restituisce evidence G16 valida con three-way equality case-insensitive."""

    return {
        "source_path": "C:\\samples\\sample.exe",
        "destination_path": "C:\\staging\\sample.exe",
        "authoritative_sha256": SHA256.upper(),
        "host_sha256": SHA256,
        "target_sha256": SHA256.upper(),
        "result": DeploymentResult.VERIFIED,
        "checked_at_utc": "2026-08-24T12:35:00Z",
        "failure_reason": None,
    }


def valid_classification(validity: RunValidity = RunValidity.VALID) -> OutcomeClassification:
    """Costruisce un verdetto G19 completo per i test del modello persistente."""

    return OutcomeClassification(
        execution_status=ClassifiedExecutionStatus.COMPLETED,
        callback_status=ClassifiedCallbackStatus.RECEIVED,
        detection_status=ClassifiedDetectionStatus.DETECTED,
        prevention_status=ClassifiedPreventionStatus.NOT_PREVENTED,
        preventor=Preventor.N_A,
        run_validity=validity,
        conflicts=(ClassificationConflict.COMPLETION_OVERRIDES_PREVENTION,),
    )


def memory_run_model_data() -> dict:
    """Build normalized T0-M metadata independently of specification conversion."""

    data = valid_run_data()
    data["experiment"].update(
        scientific_schema_version="1.3",
        technique_id="PATH-A-T0-M", mitre_id=None,
        family_id="PATH-A-T0-M", scientific_role="BENIGN_MEMORY_CONTROL",
        sample_id="PATH-A-T0-M-M01", qualifying_wazuh_rule_ids=[],
    )
    data["sample"]["sample_id"] = "PATH-A-T0-M-M01"
    return data


class IdentityModelTests(unittest.TestCase):
    """Verifica la compatibilità delle identità diagnostiche e scientifiche."""

    def test_experiment_identity_keeps_sample_id_optional_for_diagnostic_runs(self) -> None:
        identity = ExperimentIdentity(
            experiment_id="G18-REAL-CORRELATION",
            technique_id="PIPELINE_DIAGNOSTIC",
            mitre_id=None,
            run_kind=RunKind.DIAGNOSTIC,
            stage=ExperimentStage.D0,
            variant="g18-correlation-probe",
        )
        self.assertIsNone(identity.sample_id)

    def test_existing_diagnostic_sample_identity_remains_valid(self) -> None:
        identity = SampleIdentity(
            sample_id="G18-CORRELATION-PROBE",
            filename="G18_CorrelationProbe.exe",
            version="1.0.0",
            build_id="G18-CORRELATION-PROBE-BUILD-001",
            sha256=SHA256,
        )
        self.assertEqual("1.0.0", identity.version)
        self.assertEqual("G18-CORRELATION-PROBE-BUILD-001", identity.build_id)
        self.assertIsNone(identity.source_revision)

    def test_scientific_sample_identity_needs_no_fake_version_or_build_id(self) -> None:
        identity = SampleIdentity(
            sample_id="SCIENTIFIC-SAMPLE-001",
            filename="scientific-sample.exe",
            sha256=SHA256,
            source_revision="revision-001",
        )
        self.assertIsNone(identity.version)
        self.assertIsNone(identity.build_id)
        self.assertEqual("revision-001", identity.source_revision)


class RunModelTests(unittest.TestCase):
    """Verifica il contratto tipizzato e le invarianti metodologiche della Run."""

    def test_new_run_fixture_uses_current_schema_version(self) -> None:
        data = valid_run_data()
        self.assertEqual("1.1", RUN_SCHEMA_VERSION)
        self.assertEqual(RUN_SCHEMA_VERSION, data["schema_version"])

    def test_legacy_run_without_deployment_remains_valid(self) -> None:
        data = valid_run_data()
        data["schema_version"] = "1.0"
        run = Run.model_validate(data)
        self.assertEqual("1.0", run.schema_version)
        self.assertIsNone(run.deployment)
        self.assertEqual(DeploymentStatus.NOT_STARTED, run.statuses.deployment_status)
        self.assertEqual(ExecutionStatus.NOT_STARTED, run.statuses.execution_status)

    def test_valid_run_and_initial_defaults(self) -> None:
        run = Run.model_validate(valid_run_data())
        self.assertEqual(RunValidity.PENDING, run.statuses.run_validity)
        self.assertEqual(PreventionStatus.NOT_EVALUATED, run.statuses.prevention_status)
        self.assertEqual(DeploymentStatus.NOT_STARTED, run.statuses.deployment_status)
        self.assertIsNone(run.deployment)
        self.assertIsNone(run.timeline.t_execution_start)
        self.assertIsNone(run.classification)

    def test_valid_classification_round_trip_preserves_all_fields(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.VALID}
        data["classification"] = valid_classification()
        original = Run.model_validate(data)
        restored = Run.model_validate_json(original.model_dump_json())
        self.assertEqual(original.classification, restored.classification)
        self.assertEqual(valid_classification(), restored.classification)
        self.assertIsNone(restored.preventor)

    def test_invalid_classification_with_failure_is_valid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.INVALID}
        data["classification"] = valid_classification(RunValidity.INVALID)
        data["failures"] = [
            {
                "timestamp": "2026-08-24T12:35:00Z",
                "phase": "classification",
                "category": "infrastructure",
                "code": "G19_INVALID",
                "message": "Telemetria fondamentale non affidabile",
            }
        ]
        self.assertEqual(
            RunValidity.INVALID,
            Run.model_validate(data).classification.run_validity,
        )

    def test_classification_validity_must_match_statuses(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.VALID}
        data["classification"] = valid_classification(RunValidity.INVALID)
        with self.assertRaisesRegex(
            ValidationError,
            "classification.run_validity deve coincidere",
        ):
            Run.model_validate(data)

    def test_invalid_classification_without_failure_remains_invalid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.INVALID}
        data["classification"] = valid_classification(RunValidity.INVALID)
        with self.assertRaisesRegex(ValidationError, "Run INVALID deve contenere"):
            Run.model_validate(data)

    def test_verified_evidence_accepts_three_way_equality(self) -> None:
        evidence = DeploymentEvidence.model_validate(verified_deployment_data())
        self.assertEqual(DeploymentResult.VERIFIED, evidence.result)

    def test_verified_evidence_requires_host_sha256(self) -> None:
        data = verified_deployment_data()
        data["host_sha256"] = None
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_verified_evidence_requires_target_sha256(self) -> None:
        data = verified_deployment_data()
        data["target_sha256"] = None
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_verified_evidence_rejects_hash_mismatch(self) -> None:
        data = verified_deployment_data()
        data["target_sha256"] = OTHER_SHA256
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_failure_evidence_requires_failure_reason(self) -> None:
        data = verified_deployment_data()
        data.update({"result": DeploymentResult.VMWARE_COPY_FAILURE, "failure_reason": None})
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_verified_evidence_rejects_failure_reason(self) -> None:
        data = verified_deployment_data()
        data["failure_reason"] = "unexpected"
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_verified_run_is_valid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"deployment_status": DeploymentStatus.VERIFIED}
        data["deployment"] = verified_deployment_data()
        run = Run.model_validate(data)
        self.assertEqual(DeploymentStatus.VERIFIED, run.statuses.deployment_status)

    def test_verified_status_requires_evidence(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"deployment_status": DeploymentStatus.VERIFIED}
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_not_started_status_rejects_evidence(self) -> None:
        data = valid_run_data()
        data["deployment"] = verified_deployment_data()
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_failed_status_accepts_failure_evidence(self) -> None:
        data = valid_run_data()
        evidence = verified_deployment_data()
        evidence.update(
            {
                "result": DeploymentResult.VMWARE_COPY_FAILURE,
                "failure_reason": "Copia VMware fallita.",
            }
        )
        data["statuses"] = {"deployment_status": DeploymentStatus.FAILED}
        data["deployment"] = evidence
        run = Run.model_validate(data)
        self.assertEqual(DeploymentStatus.FAILED, run.statuses.deployment_status)

    def test_failed_status_rejects_verified_evidence(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"deployment_status": DeploymentStatus.FAILED}
        data["deployment"] = verified_deployment_data()
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_deployment_authoritative_sha256_must_match_sample(self) -> None:
        data = valid_run_data()
        evidence = verified_deployment_data()
        evidence.update(
            {
                "authoritative_sha256": OTHER_SHA256,
                "host_sha256": OTHER_SHA256,
                "target_sha256": OTHER_SHA256,
            }
        )
        data["statuses"] = {"deployment_status": DeploymentStatus.VERIFIED}
        data["deployment"] = evidence
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_failed_deployment_authoritative_sha256_must_match_sample(self) -> None:
        data = valid_run_data()
        evidence = verified_deployment_data()
        evidence.update(
            {
                "authoritative_sha256": OTHER_SHA256,
                "result": DeploymentResult.LOCAL_HASH_FAILURE,
                "failure_reason": "Hash Host non disponibile.",
            }
        )
        data["statuses"] = {"deployment_status": DeploymentStatus.FAILED}
        data["deployment"] = evidence
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_execution_started_requires_verified_deployment(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"execution_status": ExecutionStatus.STARTED}
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_execution_started_accepts_verified_deployment(self) -> None:
        data = valid_run_data()
        data["statuses"] = {
            "deployment_status": DeploymentStatus.VERIFIED,
            "execution_status": ExecutionStatus.STARTED,
        }
        data["deployment"] = verified_deployment_data()
        run = Run.model_validate(data)
        self.assertEqual(ExecutionStatus.STARTED, run.statuses.execution_status)

    def test_deployment_json_round_trip_preserves_information(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"deployment_status": DeploymentStatus.VERIFIED}
        data["deployment"] = verified_deployment_data()
        original = Run.model_validate(data)
        restored = Run.model_validate_json(original.model_dump_json())
        self.assertEqual(original, restored)

    def test_deployment_evidence_rejects_extra_field(self) -> None:
        data = verified_deployment_data()
        data["unexpected"] = True
        with self.assertRaises(ValidationError):
            DeploymentEvidence.model_validate(data)

    def test_extra_field_is_rejected(self) -> None:
        data = valid_run_data()
        data["unexpected"] = True
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_naive_datetime_is_rejected(self) -> None:
        data = valid_run_data()
        data["created_at_utc"] = datetime(2026, 8, 24, 12, 0)
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_datetime_is_normalized_to_utc(self) -> None:
        data = valid_run_data()
        data["created_at_utc"] = datetime(
            2026, 8, 24, 14, 0, tzinfo=timezone(timedelta(hours=2))
        )
        run = Run.model_validate(data)
        self.assertEqual(datetime(2026, 8, 24, 12, 0, tzinfo=timezone.utc), run.created_at_utc)

    def test_valid_sha256_is_accepted_case_insensitively(self) -> None:
        data = valid_run_data()
        data["sample"]["sha256"] = "ABCDEF12" * 8
        self.assertEqual("ABCDEF12" * 8, Run.model_validate(data).sample.sha256)

    def test_invalid_sha256_is_rejected(self) -> None:
        data = valid_run_data()
        data["sample"]["sha256"] = "not-a-sha256"
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_valid_run_id_is_accepted(self) -> None:
        run = Run.model_validate(valid_run_data())
        self.assertEqual("RUN-20260824T123456.123456Z-A1B2C3D4", run.run_id)

    def test_invalid_run_id_is_rejected(self) -> None:
        data = valid_run_data()
        data["run_id"] = "RUN-20260824-A1B2C3D4"
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_d0_diagnostic_is_valid(self) -> None:
        data = valid_run_data()
        data["experiment"]["run_kind"] = RunKind.DIAGNOSTIC
        data["experiment"]["stage"] = ExperimentStage.D0
        Run.model_validate(data)

    def test_d0_diagnostic_without_mitre_is_valid(self) -> None:
        data = valid_run_data()
        data["experiment"]["run_kind"] = RunKind.DIAGNOSTIC
        data["experiment"]["stage"] = ExperimentStage.D0
        data["experiment"]["technique_id"] = "PIPELINE_DIAGNOSTIC"
        data["experiment"]["mitre_id"] = None
        run = Run.model_validate(data)
        self.assertIsNone(run.experiment.mitre_id)

    def test_d0_experiment_is_invalid(self) -> None:
        data = valid_run_data()
        data["experiment"]["stage"] = ExperimentStage.D0
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_t0_to_t3_experiment_are_valid(self) -> None:
        for stage in (
            ExperimentStage.T0,
            ExperimentStage.T1,
            ExperimentStage.T2,
            ExperimentStage.T3,
        ):
            with self.subTest(stage=stage):
                data = valid_run_data()
                data["experiment"]["stage"] = stage
                Run.model_validate(data)

    def test_t0_to_t3_experiment_without_mitre_are_invalid(self) -> None:
        for stage in (
            ExperimentStage.T0,
            ExperimentStage.T1,
            ExperimentStage.T2,
            ExperimentStage.T3,
        ):
            with self.subTest(stage=stage):
                data = valid_run_data()
                data["experiment"]["stage"] = stage
                data["experiment"]["mitre_id"] = None
                with self.assertRaises(ValidationError):
                    Run.model_validate(data)

    def test_t0_to_t3_experiment_with_empty_mitre_are_invalid(self) -> None:
        for stage in (
            ExperimentStage.T0,
            ExperimentStage.T1,
            ExperimentStage.T2,
            ExperimentStage.T3,
        ):
            for mitre_id in ("", "   "):
                with self.subTest(stage=stage, mitre_id=repr(mitre_id)):
                    data = valid_run_data()
                    data["experiment"]["stage"] = stage
                    data["experiment"]["mitre_id"] = mitre_id
                    with self.assertRaises(ValidationError):
                        Run.model_validate(data)

    def test_t0_to_t3_diagnostic_are_invalid(self) -> None:
        for stage in (
            ExperimentStage.T0,
            ExperimentStage.T1,
            ExperimentStage.T2,
            ExperimentStage.T3,
        ):
            with self.subTest(stage=stage):
                data = valid_run_data()
                data["experiment"]["run_kind"] = RunKind.DIAGNOSTIC
                data["experiment"]["stage"] = stage
                with self.assertRaises(ValidationError):
                    Run.model_validate(data)

    def test_prevented_without_preventor_is_invalid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"prevention_status": PreventionStatus.PREVENTED}
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_prevented_with_preventor_is_valid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"prevention_status": PreventionStatus.PREVENTED}
        data["preventor"] = "Wazuh active response"
        Run.model_validate(data)

    def test_preventor_with_not_prevented_is_invalid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"prevention_status": PreventionStatus.NOT_PREVENTED}
        data["preventor"] = "unexpected"
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_invalid_without_failure_is_invalid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.INVALID}
        with self.assertRaises(ValidationError):
            Run.model_validate(data)

    def test_invalid_with_failure_is_valid(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.INVALID}
        data["failures"] = [
            {
                "timestamp": "2026-08-24T12:35:00Z",
                "phase": "execution",
                "category": "infrastructure",
                "code": "E001",
                "message": "Readiness failed",
            }
        ]
        Run.model_validate(data)

    def test_nested_prevention_status_assignment_is_rejected(self) -> None:
        run = Run.model_validate(valid_run_data())
        with self.assertRaises(ValidationError):
            run.statuses.prevention_status = PreventionStatus.PREVENTED

    def test_nested_run_validity_assignment_is_rejected(self) -> None:
        run = Run.model_validate(valid_run_data())
        with self.assertRaises(ValidationError):
            run.statuses.run_validity = RunValidity.INVALID

    def test_top_level_assignment_is_rejected(self) -> None:
        run = Run.model_validate(valid_run_data())
        with self.assertRaises(ValidationError):
            run.preventor = "unexpected"

    def test_failures_cannot_be_modified_in_place(self) -> None:
        run = Run.model_validate(valid_run_data())
        self.assertIsInstance(run.failures, tuple)
        with self.assertRaises(AttributeError):
            run.failures.append("unexpected")

    def test_failure_list_input_is_converted_to_immutable_tuple(self) -> None:
        data = valid_run_data()
        data["statuses"] = {"run_validity": RunValidity.INVALID}
        data["failures"] = [
            {
                "timestamp": "2026-08-24T12:35:00Z",
                "phase": "execution",
                "category": "infrastructure",
                "code": "E001",
                "message": "Readiness failed",
            }
        ]
        run = Run.model_validate(data)
        self.assertIsInstance(run.failures, tuple)
        self.assertEqual(1, len(run.failures))

    def test_json_round_trip_preserves_information(self) -> None:
        data = deepcopy(valid_run_data())
        data["timeline"] = {"readiness_completed_at": "2026-08-24T14:35:00+02:00"}
        original = Run.model_validate(data)
        restored = Run.model_validate_json(original.model_dump_json())
        self.assertEqual(original, restored)
        self.assertIsInstance(restored.failures, tuple)
        self.assertEqual(timezone.utc, restored.timeline.readiness_completed_at.tzinfo)
        self.assertEqual(
            ("60001", "60002"), restored.experiment.qualifying_wazuh_rule_ids
        )
        self.assertIsNone(restored.experiment.sample_id)
        self.assertEqual("1.0.0", restored.sample.version)
        self.assertEqual("BUILD-001", restored.sample.build_id)
        self.assertIsNone(restored.sample.source_revision)

    def test_historical_experiment_identity_without_qualifying_rules_is_readable(self) -> None:
        data = valid_run_data()
        del data["experiment"]["qualifying_wazuh_rule_ids"]

        run = Run.model_validate(data)

        self.assertEqual((), run.experiment.qualifying_wazuh_rule_ids)

    def test_d0_without_mitre_json_round_trip_preserves_none(self) -> None:
        data = valid_run_data()
        data["experiment"].update(
            {
                "run_kind": RunKind.DIAGNOSTIC,
                "stage": ExperimentStage.D0,
                "technique_id": "PIPELINE_DIAGNOSTIC",
                "mitre_id": None,
            }
        )
        original = Run.model_validate(data)
        restored = Run.model_validate_json(original.model_dump_json())
        self.assertEqual(original, restored)
        self.assertIsNone(restored.experiment.mitre_id)


class BenignMemoryIdentityTests(unittest.TestCase):
    """Protect normalized T0-M identity without relaxing historical contracts."""

    def test_specification_conversion_and_run_json_preserve_identity(self) -> None:
        from edrbench.experiment_specifications import ScientificRunSpecificationV1_3
        from tests.unit.test_experiment_specifications import memory_specification_data

        specification = ScientificRunSpecificationV1_3.model_validate(
            memory_specification_data()
        )
        identity = specification.experiment.to_run_identity()
        data = memory_run_model_data()
        data["experiment"] = identity.model_dump()
        run = Run.model_validate(data)
        self.assertIsInstance(run.experiment, BenignMemoryExperimentIdentity)
        self.assertEqual(identity, run.experiment)
        self.assertEqual("1.1", RUN_SCHEMA_VERSION)
        self.assertEqual("1.1", run.schema_version)
        self.assertEqual(run, Run.model_validate_json(run.model_dump_json()))

    def test_normalized_memory_identity_rejects_partial_and_hybrid_contracts(self) -> None:
        missing = object()
        cases = [
            ("stage", value) for value in ("D0", "T1", "T2", "T3")
        ] + [
            ("scientific_schema_version", "1.2"),
            ("run_kind", "DIAGNOSTIC"), ("technique_id", "PATH-A-T1543-003"),
            ("family_id", "PATH-A-T1543-003"),
            ("scientific_role", "BENIGN_FALSE_POSITIVE_CONTROL"),
            ("mitre_id", "T1543.003"), ("qualifying_wazuh_rule_ids", ["61138"]),
            ("qualifying_wazuh_rule_ids", None),
        ]
        for field in ("family_id", "scientific_role", "sample_id"):
            cases.extend((field, value) for value in (None, "", " "))
        cases.extend(
            (field, missing) for field in (
                "technique_id", "family_id", "scientific_role", "mitre_id",
                "sample_id", "qualifying_wazuh_rule_ids", "stage", "run_kind",
                "scientific_schema_version",
            )
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                data = memory_run_model_data()["experiment"]
                if value is missing:
                    del data[field]
                else:
                    data[field] = value
                with self.assertRaises(ValidationError):
                    BenignMemoryExperimentIdentity.model_validate(data)
                run_data = memory_run_model_data()
                run_data["experiment"] = data
                with self.assertRaises(ValidationError):
                    Run.model_validate(run_data)

    def test_legacy_identity_is_not_reinterpreted_from_technique_id(self) -> None:
        for stage in ("T0", "T1", "T2", "T3"):
            data = valid_run_data()
            data["experiment"].update(stage=stage, technique_id="PATH-A-T0-M")
            del data["experiment"]["qualifying_wazuh_rule_ids"]
            identity = ExperimentIdentity.model_validate(data["experiment"])
            run = Run.model_validate(data)
            self.assertIs(type(run.experiment), ExperimentIdentity)
            self.assertEqual(identity, run.experiment)
            self.assertEqual((), identity.qualifying_wazuh_rule_ids)
            self.assertEqual(
                {"experiment_id", "technique_id", "mitre_id", "run_kind",
                 "stage", "variant", "sample_id", "qualifying_wazuh_rule_ids"},
                set(identity.model_dump()),
            )
            self.assertEqual(run, Run.model_validate_json(run.model_dump_json()))

    def test_memory_run_rejects_missing_blank_or_mismatching_sample(self) -> None:
        missing = object()
        for value in (missing, None, "", " ", "PATH-A-T0-M-M02"):
            data = memory_run_model_data()
            if value is missing:
                del data["sample"]["sample_id"]
            else:
                data["sample"]["sample_id"] = value
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Run.model_validate(data)


if __name__ == "__main__":
    unittest.main()
