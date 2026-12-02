"""Verifica filesystem, aggiornamenti validati e persistenza atomica del G14.3.

Run e directory temporanee sono gli input; albero canonico e metadata sono gli
output osservati. La suite forza collisioni e failure di scrittura per verificare
rollback locale, identità immutabile, schema corrente e chiusura write-once.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from edrbench.models import (
    DeploymentStatus,
    DetectionStatus,
    ExecutionStatus,
    InfrastructureStatus,
    PreventionStatus,
    Run,
    RUN_SCHEMA_VERSION,
)
from edrbench.storage import (
    RunIdentityMismatchError,
    RunSchemaReadOnlyError,
    RunStore,
    generate_run_id,
    validate_updated_run,
)
from edrbench.storage.run_store import (
    RUN_DIRECTORIES,
    RUN_METADATA_FILENAME,
    RunClosedError,
)
from edrbench.outcome_models import (
    CallbackStatus as ClassifiedCallbackStatus,
    DetectionStatus as ClassifiedDetectionStatus,
    ExecutionStatus as ClassifiedExecutionStatus,
    OutcomeClassification,
    PreventionStatus as ClassifiedPreventionStatus,
    Preventor,
)
from edrbench.models import RunValidity
from tests.unit.test_models import memory_run_model_data


SHA256 = "a" * 64
RUN_ID_PATTERN = re.compile(r"^RUN-\d{8}T\d{6}\.\d{6}Z-[0-9A-F]{8}$")


def valid_run(run_id: str | None = None) -> Run:
    """Costruisce una Run valida per isolare le prove del layer di persistenza."""

    return Run.model_validate(
        {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": run_id or generate_run_id(),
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
                "baseline_manifest_sha256": SHA256,
            },
            "edr": {
                "product": "Wazuh",
                "server_version": "4.14.7",
                "agent_version": "4.14.7",
                "agent_id": "001",
                "relevant_configuration_hash": SHA256,
            },
        }
    )


def verified_run(run_id: str | None = None) -> Run:
    """Costruisce una Run con deployment verificato per i test di execution."""

    run = valid_run(run_id)
    return validate_updated_run(
        run,
        {
            "statuses": {"deployment_status": DeploymentStatus.VERIFIED},
            "deployment": {
                "source_path": "C:\\samples\\sample.exe",
                "destination_path": "C:\\staging\\sample.exe",
                "authoritative_sha256": SHA256,
                "host_sha256": SHA256,
                "target_sha256": SHA256,
                "result": "VERIFIED",
                "checked_at_utc": "2026-08-24T12:35:00Z",
                "failure_reason": None,
            },
        },
    )


def legacy_run(run_id: str | None = None) -> Run:
    """Costruisce una Run schema 1.0 valida ma disponibile in sola lettura."""

    data = valid_run(run_id).model_dump(mode="python")
    data["schema_version"] = "1.0"
    return Run.model_validate(data)


def write_legacy_metadata_directly(store: RunStore, run: Run) -> Path:
    """Scrive un payload G14/G15 raw privo dei campi introdotti da G16."""

    run_directory = store.run_path(run.run_id)
    run_directory.mkdir(parents=True)
    metadata_path = run_directory / RUN_METADATA_FILENAME
    payload = run.model_dump(mode="json")
    payload["schema_version"] = "1.0"
    payload.pop("deployment")
    payload["statuses"].pop("deployment_status")
    metadata_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return metadata_path


class RunStoreTests(unittest.TestCase):
    """Verifica le garanzie transazionali e identitarie offerte da RunStore."""

    def test_generated_run_id_matches_domain_format(self) -> None:
        run_id = generate_run_id()
        self.assertRegex(run_id, RUN_ID_PATTERN)
        self.assertEqual(run_id, valid_run(run_id).run_id)

    def test_generated_run_ids_are_practically_unique(self) -> None:
        identifiers = {generate_run_id() for _ in range(1_000)}
        self.assertEqual(1_000, len(identifiers))

    def test_create_run_builds_complete_directory_structure_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory) / "custom-results"
            store = RunStore(root)
            run = valid_run()
            run_directory = store.create_run(run)

            self.assertEqual(root / run.run_id, run_directory)
            for relative_directory in RUN_DIRECTORIES:
                self.assertTrue((run_directory / relative_directory).is_dir())
            self.assertTrue((run_directory / RUN_METADATA_FILENAME).is_file())

    def test_new_run_includes_derived_correlation_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run_directory = store.create_run(valid_run())
            self.assertTrue((run_directory / "correlation").is_dir())

    def test_metadata_is_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            metadata_path = store.create_run(run) / RUN_METADATA_FILENAME
            parsed = json.loads(metadata_path.read_text(encoding="utf-8"))
            self.assertEqual(run.run_id, parsed["run_id"])

    def test_run_round_trip_through_disk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            restored = store.load_run(run.run_id)
            self.assertEqual(run, restored)
            self.assertIsNone(restored.experiment.sample_id)
            self.assertEqual("1.0.0", restored.sample.version)
            self.assertEqual("BUILD-001", restored.sample.build_id)
            self.assertIsNone(restored.sample.source_revision)

    def test_create_rejects_existing_run_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            with self.assertRaises(FileExistsError):
                store.create_run(run)

    def test_initial_save_failure_removes_new_run_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            run_directory = store.run_path(run.run_id)

            with patch.object(store, "save_run", side_effect=OSError("initial save failed")):
                with self.assertRaisesRegex(OSError, "initial save failed"):
                    store.create_run(run)

            self.assertFalse(run_directory.exists())
            self.assertFalse((run_directory / RUN_METADATA_FILENAME).exists())

    def test_retry_after_initial_save_failure_can_reuse_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()

            with patch.object(store, "save_run", side_effect=OSError("initial save failed")):
                with self.assertRaises(OSError):
                    store.create_run(run)

            run_directory = store.create_run(run)
            self.assertTrue((run_directory / RUN_METADATA_FILENAME).is_file())

    def test_subdirectory_creation_failure_removes_new_run_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            run_directory = store.run_path(run.run_id)
            original_mkdir = Path.mkdir

            def fail_callback_directory(path: Path, *args: object, **kwargs: object) -> None:
                """Simula una failure mirata durante la costruzione dell'albero della Run."""

                if path == run_directory / "callback":
                    raise OSError("subdirectory creation failed")
                original_mkdir(path, *args, **kwargs)

            with patch("edrbench.storage.run_store.Path.mkdir", new=fail_callback_directory):
                with self.assertRaisesRegex(OSError, "subdirectory creation failed"):
                    store.create_run(run)

            self.assertFalse(run_directory.exists())

    def test_failed_creation_does_not_remove_other_runs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            existing_run = valid_run()
            existing_directory = store.create_run(existing_run)
            new_run = valid_run()

            with patch.object(store, "save_run", side_effect=OSError("initial save failed")):
                with self.assertRaises(OSError):
                    store.create_run(new_run)

            self.assertTrue(existing_directory.is_dir())
            self.assertEqual(existing_run, store.load_run(existing_run.run_id))
            self.assertFalse(store.run_path(new_run.run_id).exists())

    def test_load_rejects_metadata_that_violates_schema(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            metadata_path = store.create_run(run) / RUN_METADATA_FILENAME
            metadata_path.write_text('{"schema_version":"invalid"}', encoding="utf-8")
            with self.assertRaises(ValidationError):
                store.load_run(run.run_id)

    def test_load_run_accepts_legacy_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            current = valid_run()
            metadata_path = write_legacy_metadata_directly(store, current)
            raw_payload = json.loads(metadata_path.read_text(encoding="utf-8"))

            self.assertNotIn("deployment", raw_payload)
            self.assertNotIn("deployment_status", raw_payload["statuses"])

            loaded = store.load_run(current.run_id)

            self.assertEqual("1.0", loaded.schema_version)
            self.assertIsNone(loaded.deployment)
            self.assertEqual(DeploymentStatus.NOT_STARTED, loaded.statuses.deployment_status)

    def test_validate_updated_run_rejects_legacy_run(self) -> None:
        legacy = legacy_run()
        with self.assertRaises(RunSchemaReadOnlyError):
            validate_updated_run(
                legacy,
                {"statuses": {"infrastructure_status": InfrastructureStatus.READY}},
            )

    def test_create_run_rejects_legacy_without_filesystem_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory) / "results"
            store = RunStore(root)
            legacy = legacy_run()

            with self.assertRaises(RunSchemaReadOnlyError):
                store.create_run(legacy)

            self.assertFalse(root.exists())
            self.assertFalse(store.run_path(legacy.run_id).exists())
            self.assertFalse(
                (store.run_path(legacy.run_id) / RUN_METADATA_FILENAME).exists()
            )
            for relative_directory in RUN_DIRECTORIES:
                self.assertFalse(
                    (store.run_path(legacy.run_id) / relative_directory).exists()
                )

    def test_save_run_rejects_legacy_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            with self.assertRaises(RunSchemaReadOnlyError):
                store.save_run(legacy_run())

    def test_rejected_legacy_save_preserves_existing_metadata_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            current = valid_run()
            metadata_path = write_legacy_metadata_directly(store, current)
            original_payload = metadata_path.read_bytes()
            loaded = store.load_run(current.run_id)

            with self.assertRaises(RunSchemaReadOnlyError):
                store.save_run(loaded)

            self.assertEqual(original_payload, metadata_path.read_bytes())

    def test_current_schema_create_save_update_and_load_remain_supported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            current = valid_run()
            store.create_run(current)
            updated = validate_updated_run(
                current,
                {"statuses": {"infrastructure_status": InfrastructureStatus.READY}},
            )
            store.save_run(updated)

            loaded = store.load_run(current.run_id)

            self.assertEqual(RUN_SCHEMA_VERSION, loaded.schema_version)
            self.assertEqual(InfrastructureStatus.READY, loaded.statuses.infrastructure_status)

    def test_validated_update_returns_new_run_without_mutating_original(self) -> None:
        original = valid_run()
        statuses = original.statuses.model_dump(mode="python")
        statuses["infrastructure_status"] = InfrastructureStatus.READY
        updated = validate_updated_run(original, {"statuses": statuses})

        self.assertIsNot(original, updated)
        self.assertEqual(InfrastructureStatus.NOT_EVALUATED, original.statuses.infrastructure_status)
        self.assertEqual(InfrastructureStatus.READY, updated.statuses.infrastructure_status)

    def test_partial_status_update_preserves_other_statuses(self) -> None:
        original = validate_updated_run(
            verified_run(),
            {
                "statuses": {
                    "infrastructure_status": InfrastructureStatus.READY,
                    "detection_status": DetectionStatus.DETECTED,
                }
            },
        )
        updated = validate_updated_run(
            original,
            {"statuses": {"execution_status": ExecutionStatus.STARTED}},
        )

        self.assertEqual(InfrastructureStatus.READY, updated.statuses.infrastructure_status)
        self.assertEqual(DetectionStatus.DETECTED, updated.statuses.detection_status)
        self.assertEqual(ExecutionStatus.STARTED, updated.statuses.execution_status)

    def test_partial_nested_timeline_update_preserves_other_fields(self) -> None:
        original = validate_updated_run(
            valid_run(),
            {
                "timeline": {
                    "readiness_completed_at": "2026-08-24T12:35:00Z",
                    "t_execution_start": "2026-08-24T12:36:00Z",
                }
            },
        )
        updated = validate_updated_run(
            original,
            {"timeline": {"execution_ended_at": "2026-08-24T12:37:00Z"}},
        )

        self.assertEqual(
            original.timeline.readiness_completed_at,
            updated.timeline.readiness_completed_at,
        )
        self.assertEqual(original.timeline.t_execution_start, updated.timeline.t_execution_start)
        self.assertIsNotNone(updated.timeline.execution_ended_at)

    def test_recursive_patch_does_not_mutate_original_or_changes(self) -> None:
        original = verified_run()
        changes = {"statuses": {"execution_status": "STARTED"}}
        updated = validate_updated_run(original, changes)

        self.assertEqual(ExecutionStatus.NOT_STARTED, original.statuses.execution_status)
        self.assertEqual({"statuses": {"execution_status": "STARTED"}}, changes)
        self.assertEqual(ExecutionStatus.STARTED, updated.statuses.execution_status)

    def test_failures_collection_is_replaced_not_concatenated(self) -> None:
        first_failure = {
            "timestamp": "2026-08-24T12:35:00Z",
            "phase": "execution",
            "category": "infrastructure",
            "code": "E001",
            "message": "First failure",
        }
        second_failure = {**first_failure, "code": "E002", "message": "Second failure"}
        replacement = {**first_failure, "code": "E003", "message": "Replacement failure"}
        original = validate_updated_run(
            valid_run(),
            {"failures": [first_failure, second_failure]},
        )
        updated = validate_updated_run(original, {"failures": [replacement]})

        self.assertEqual(2, len(original.failures))
        self.assertEqual(1, len(updated.failures))
        self.assertEqual("E003", updated.failures[0].code)

    def test_partial_prevented_patch_without_preventor_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_updated_run(
                valid_run(),
                {"statuses": {"prevention_status": PreventionStatus.PREVENTED}},
            )

    def test_coordinated_prevented_patch_with_preventor_is_valid(self) -> None:
        updated = validate_updated_run(
            valid_run(),
            {
                "statuses": {"prevention_status": PreventionStatus.PREVENTED},
                "preventor": "Wazuh active response",
            },
        )

        self.assertEqual(PreventionStatus.PREVENTED, updated.statuses.prevention_status)
        self.assertEqual("Wazuh active response", updated.preventor)

    def test_unknown_nested_field_in_patch_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_updated_run(valid_run(), {"statuses": {"unknown_status": "INVALID"}})

    def test_update_rejects_baseline_identity_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"baseline": {"baseline_id": "other"}})

    def test_update_rejects_sample_identity_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"sample": {"sample_id": "other"}})

    def test_update_rejects_experiment_identity_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"experiment": {"experiment_id": "other"}})

    def test_update_rejects_framework_identity_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"framework": {"git_dirty": True}})

    def test_update_rejects_edr_identity_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"edr": {"agent_id": "other"}})

    def test_update_rejects_run_id_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"run_id": generate_run_id()})

    def test_update_rejects_created_at_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"created_at_utc": "2026-08-25T00:00:00Z"})

    def test_update_rejects_schema_version_patch(self) -> None:
        with self.assertRaises(RunIdentityMismatchError):
            validate_updated_run(valid_run(), {"schema_version": "2.0"})

    def test_runtime_fields_can_be_updated_together(self) -> None:
        original = valid_run()
        updated = validate_updated_run(
            original,
            {
                "timeline": {"t_execution_start": "2026-08-24T12:36:00Z"},
                "statuses": {
                    "infrastructure_status": "READY",
                    "prevention_status": "PREVENTED",
                },
                "preventor": "Wazuh active response",
                "failures": [
                    {
                        "timestamp": "2026-08-24T12:35:00Z",
                        "phase": "readiness",
                        "category": "transient",
                        "code": "W001",
                        "message": "Recovered transient condition",
                    }
                ],
            },
        )

        self.assertIsNone(original.timeline.t_execution_start)
        self.assertEqual(InfrastructureStatus.READY, updated.statuses.infrastructure_status)
        self.assertEqual(PreventionStatus.PREVENTED, updated.statuses.prevention_status)
        self.assertEqual("Wazuh active response", updated.preventor)
        self.assertEqual(1, len(updated.failures))

    def test_save_rejects_independent_run_with_different_baseline_and_preserves_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            original = valid_run()
            run_directory = store.create_run(original)
            metadata_path = run_directory / RUN_METADATA_FILENAME
            original_bytes = metadata_path.read_bytes()
            candidate_data = original.model_dump(mode="python")
            candidate_data["baseline"]["baseline_id"] = "EDRBENCH-WAZUH-BL-v999"
            candidate = Run.model_validate(candidate_data)

            with self.assertRaises(RunIdentityMismatchError):
                store.save_run(candidate)

            self.assertEqual(original_bytes, metadata_path.read_bytes())
            self.assertEqual(original.baseline, store.load_run(original.run_id).baseline)

    def test_save_rejects_independent_run_with_different_sample(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            original = valid_run()
            run_directory = store.create_run(original)
            metadata_path = run_directory / RUN_METADATA_FILENAME
            original_bytes = metadata_path.read_bytes()
            candidate_data = original.model_dump(mode="python")
            candidate_data["sample"]["sample_id"] = "SAMPLE-OTHER"
            candidate = Run.model_validate(candidate_data)

            with self.assertRaises(RunIdentityMismatchError):
                store.save_run(candidate)

            self.assertEqual(original_bytes, metadata_path.read_bytes())

    def test_create_run_allows_first_metadata_save(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            run_directory = store.create_run(run)

            self.assertEqual(run, store.load_run(run.run_id))
            self.assertTrue((run_directory / RUN_METADATA_FILENAME).is_file())

    def test_save_and_load_preserve_classification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            classification = OutcomeClassification(
                execution_status=ClassifiedExecutionStatus.COMPLETED,
                callback_status=ClassifiedCallbackStatus.RECEIVED,
                detection_status=ClassifiedDetectionStatus.DETECTED,
                prevention_status=ClassifiedPreventionStatus.NOT_PREVENTED,
                preventor=Preventor.N_A,
                run_validity=RunValidity.VALID,
            )
            run = validate_updated_run(
                valid_run(),
                {
                    "statuses": {"run_validity": RunValidity.VALID},
                    "classification": classification,
                },
            )
            store.create_run(run)
            self.assertEqual(classification, store.load_run(run.run_id).classification)

    def test_invalid_update_is_rejected_by_full_validation(self) -> None:
        original = valid_run()
        statuses = original.statuses.model_dump(mode="python")
        statuses["prevention_status"] = "PREVENTED"
        with self.assertRaises(ValidationError):
            validate_updated_run(original, {"statuses": statuses})

    def test_atomic_failure_preserves_previous_metadata_and_removes_temporary_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            run_directory = store.create_run(run)
            metadata_path = run_directory / RUN_METADATA_FILENAME
            original_payload = metadata_path.read_bytes()

            with patch("edrbench.storage.run_store.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    store.save_run(run)

            self.assertEqual(original_payload, metadata_path.read_bytes())
            self.assertEqual([], list(run_directory.glob(f".{RUN_METADATA_FILENAME}.*.tmp")))

    def test_custom_results_root_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            custom_root = Path(temporary_directory) / "nested" / "results"
            store = RunStore(custom_root)
            run = valid_run()
            self.assertEqual(custom_root / run.run_id, store.create_run(run))

    def test_open_run_remains_normally_updatable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            original = valid_run()
            store.create_run(original)
            updated = validate_updated_run(
                original,
                {"statuses": {"infrastructure_status": "READY"}},
            )
            store.save_run(updated)
            self.assertEqual(InfrastructureStatus.READY, store.load_run(original.run_id).statuses.infrastructure_status)

    def test_close_run_persists_timestamp_and_preserves_other_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            original = valid_run()
            run_directory = store.create_run(original)
            closed_at = datetime(2026, 8, 26, 15, 30, tzinfo=timezone.utc)

            closed = store.close_run(original.run_id, closed_at)
            payload = json.loads(
                (run_directory / RUN_METADATA_FILENAME).read_text(encoding="utf-8")
            )
            loaded = store.load_run(original.run_id)

            self.assertEqual(closed_at, closed.timeline.run_closed_at)
            self.assertEqual("2026-08-26T15:30:00Z", payload["timeline"]["run_closed_at"])
            self.assertEqual(closed, loaded)
            original_data = original.model_dump(mode="python")
            closed_data = closed.model_dump(mode="python")
            original_data["timeline"]["run_closed_at"] = closed_at
            self.assertEqual(original_data, closed_data)
            self.assertEqual("NOT_EVALUATED", closed.statuses.post_revert_status.value)

    def test_close_run_without_timestamp_uses_current_utc(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            before = datetime.now(timezone.utc)
            closed = store.close_run(run.run_id)
            after = datetime.now(timezone.utc)
            self.assertLessEqual(before, closed.timeline.run_closed_at)
            self.assertLessEqual(closed.timeline.run_closed_at, after)

    def test_save_after_closure_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            closed = store.close_run(run.run_id)
            candidate_data = closed.model_dump(mode="python")
            candidate_data["timeline"]["run_closed_at"] = None
            candidate = Run.model_validate(candidate_data)
            with self.assertRaises(RunClosedError):
                store.save_run(candidate)

    def test_resaving_same_closed_run_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            closed = store.close_run(run.run_id)
            with self.assertRaises(RunClosedError):
                store.save_run(closed)

    def test_validate_updated_run_rejects_closed_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            closed = store.close_run(run.run_id)
            with self.assertRaises(RunClosedError):
                validate_updated_run(closed, {})

    def test_second_close_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            store.close_run(run.run_id)
            with self.assertRaises(RunClosedError):
                store.close_run(run.run_id)

    def test_manual_open_to_closed_save_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            candidate_data = run.model_dump(mode="python")
            candidate_data["timeline"]["run_closed_at"] = "2026-08-26T15:30:00Z"
            manually_closed = Run.model_validate(candidate_data)
            with self.assertRaises(RunClosedError):
                store.save_run(manually_closed)
            self.assertIsNone(store.load_run(run.run_id).timeline.run_closed_at)

    def test_existing_open_metadata_with_null_closure_remains_updatable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            store.create_run(run)
            loaded = store.load_run(run.run_id)
            self.assertIsNone(loaded.timeline.run_closed_at)
            updated = validate_updated_run(
                loaded,
                {"statuses": {"artifact_status": "EXPORTED"}},
            )
            store.save_run(updated)
            self.assertEqual("EXPORTED", store.load_run(run.run_id).statuses.artifact_status.value)

    def test_close_failure_preserves_open_metadata_and_removes_temporary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            run = valid_run()
            run_directory = store.create_run(run)
            metadata_path = run_directory / RUN_METADATA_FILENAME
            original_payload = metadata_path.read_bytes()
            with patch(
                "edrbench.storage.run_store.os.replace",
                side_effect=OSError("close replace failed"),
            ):
                with self.assertRaises(OSError):
                    store.close_run(run.run_id)
            self.assertEqual(original_payload, metadata_path.read_bytes())
            self.assertIsNone(store.load_run(run.run_id).timeline.run_closed_at)
            self.assertEqual(
                [],
                list(run_directory.glob(f".{RUN_METADATA_FILENAME}.*.tmp")),
            )


class BenignMemoryRunStoreTests(unittest.TestCase):
    """Verify memory-control metadata with unchanged storage semantics."""

    def test_memory_identity_survives_create_update_load_and_close(self) -> None:
        run = Run.model_validate(memory_run_model_data())
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            store.create_run(run)
            self.assertEqual(run, store.load_run(run.run_id))
            updated = validate_updated_run(
                run, {"statuses": {"infrastructure_status": "READY"}}
            )
            store.save_run(updated)
            self.assertEqual(updated, store.load_run(run.run_id))
            closed = store.close_run(run.run_id)
            self.assertEqual(run.experiment, closed.experiment)
            self.assertEqual(closed, store.load_run(run.run_id))
            with self.assertRaises(RunClosedError):
                store.save_run(closed)

    def test_archetype_identity_cannot_be_replaced_in_existing_metadata(self) -> None:
        run = Run.model_validate(memory_run_model_data())
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            directory = store.create_run(run)
            path = directory / RUN_METADATA_FILENAME
            original = path.read_bytes()
            data = run.model_dump(mode="python")
            data["experiment"]["sample_id"] = "PATH-A-T0-M-M02"
            data["sample"]["sample_id"] = "PATH-A-T0-M-M02"
            with self.assertRaises(RunIdentityMismatchError):
                store.save_run(Run.model_validate(data))
            with self.assertRaises(RunIdentityMismatchError):
                validate_updated_run(run, {"experiment": data["experiment"]})
            self.assertEqual(original, path.read_bytes())

    def test_load_revalidates_memory_identity_and_sample_binding(self) -> None:
        run = Run.model_validate(memory_run_model_data())
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = RunStore(temporary_directory)
            directory = store.create_run(run)
            path = directory / RUN_METADATA_FILENAME
            for section, field, value in (
                ("experiment", "mitre_id", "T1543.003"),
                ("experiment", "qualifying_wazuh_rule_ids", ["61138"]),
                ("sample", "sample_id", "PATH-A-T0-M-M02"),
            ):
                data = run.model_dump(mode="json")
                data[section][field] = value
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.subTest(field=field), self.assertRaises(ValidationError):
                    store.load_run(run.run_id)


if __name__ == "__main__":
    unittest.main()
