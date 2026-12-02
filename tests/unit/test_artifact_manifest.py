"""Verifica creazione e controllo del pre-revert evidence manifest G20.3.

File e Run temporanei simulano l'evidence set in ingresso; gli output osservati
sono manifest, verdetti e assenza di residui. I casi negativi assicurano che
mutazioni, traversal, reparse point o inventari incompleti falliscano chiusi.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import edrbench.artifact_manifest as manifest_module
from edrbench.artifact_manifest import (
    MANIFEST_FILENAME,
    ArtifactManifestError,
    ManifestVerificationStatus,
    create_artifacts_manifest,
    verify_artifacts_manifest,
)
from edrbench.storage import RunStore
from tests.unit.test_run_store import valid_run


class ArtifactManifestTests(unittest.TestCase):
    """Verifica determinismo, sealing e failure fail-closed del manifest."""

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.store = RunStore(Path(self.temporary_directory.name) / "results")
        self.run = valid_run()
        self.run_directory = self.store.create_run(self.run)

    def write_artifact(self, relative: str, content: bytes = b"evidence") -> Path:
        path = self.run_directory / Path(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def close(self) -> None:
        self.store.close_run(self.run.run_id)

    def create(self, *required: str):
        return create_artifacts_manifest(
            self.store,
            self.run.run_id,
            ("run_metadata.json", *required),
        )

    def test_manifest_is_created_for_closed_run(self) -> None:
        self.close()
        manifest = self.create()
        self.assertTrue((self.run_directory / MANIFEST_FILENAME).is_file())
        self.assertEqual("1.0", manifest.schema_version)
        self.assertEqual("PRE_REVERT_EVIDENCE", manifest.scope)
        self.assertEqual("SHA-256", manifest.algorithm)

    def test_manifest_creation_allows_absent_post_revert_directory(self) -> None:
        self.close()
        self.assertFalse((self.run_directory / "post_revert").exists())
        manifest = self.create()
        self.assertGreaterEqual(manifest.artifact_count, 1)

    def test_manifest_creation_allows_empty_post_revert_directory(self) -> None:
        (self.run_directory / "post_revert").mkdir()
        self.close()
        manifest = self.create()
        self.assertGreaterEqual(manifest.artifact_count, 1)

    def test_manifest_creation_rejects_preexisting_post_revert_content(self) -> None:
        self.write_artifact("post_revert/preexisting.json", b"premature")
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "post_revert deve essere vuota"):
            self.create()
        self.assertFalse((self.run_directory / MANIFEST_FILENAME).exists())

    def test_open_run_is_rejected(self) -> None:
        with self.assertRaisesRegex(ArtifactManifestError, "chiusa"):
            self.create()
        self.assertFalse((self.run_directory / MANIFEST_FILENAME).exists())

    def test_recovery_must_be_empty_at_sealing(self) -> None:
        self.write_artifact("recovery/attempts/RECOVERY-001.json")
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "recovery deve essere vuota"):
            self.create()
        self.assertFalse((self.run_directory / MANIFEST_FILENAME).exists())

    def test_empty_recovery_directory_is_allowed_at_sealing(self) -> None:
        (self.run_directory / "recovery").mkdir()
        self.close()
        self.create()
        self.assertEqual(
            ManifestVerificationStatus.PASS,
            verify_artifacts_manifest(self.store, self.run.run_id).status,
        )

    def test_recovery_cannot_be_declared_as_scientific_evidence(self) -> None:
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "scope escluso"):
            self.create("recovery/attempts/RECOVERY-001.json")

    def test_recovery_root_reparse_point_is_still_rejected(self) -> None:
        self.close()
        self.create()
        recovery = self.run_directory / "recovery"
        recovery.mkdir()
        original = manifest_module._is_reparse_point
        with patch(
            "edrbench.artifact_manifest._is_reparse_point",
            side_effect=lambda path, info: path == recovery or original(path, info),
        ):
            result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.FAIL, result.status)
        self.assertTrue(any("reparse" in issue for issue in result.issues))

    def test_run_metadata_is_included(self) -> None:
        self.close()
        manifest = self.create()
        self.assertIn("run_metadata.json", {entry.path for entry in manifest.artifacts})

    def test_missing_required_artifact_is_rejected_without_manifest(self) -> None:
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "mancanti"):
            self.create("telemetry/missing.json")
        self.assertFalse((self.run_directory / MANIFEST_FILENAME).exists())

    def test_required_paths_are_canonicalized_and_recorded(self) -> None:
        self.write_artifact("telemetry/wazuh_alerts.json")
        self.close()
        manifest = self.create("telemetry\\wazuh_alerts.json")
        self.assertEqual(
            ("run_metadata.json", "telemetry/wazuh_alerts.json"),
            manifest.required_paths,
        )

    def test_required_path_traversal_is_rejected(self) -> None:
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "traversal"):
            self.create("../outside.bin")

    def test_artifacts_are_sorted_deterministically(self) -> None:
        self.write_artifact("diagnostics/z.txt")
        self.write_artifact("callback/a.json")
        self.close()
        manifest = self.create()
        paths = tuple(entry.path for entry in manifest.artifacts)
        self.assertEqual(tuple(sorted(paths)), paths)

    def test_known_sha256_and_size_are_recorded(self) -> None:
        self.write_artifact("diagnostics/known.bin", b"abc")
        self.close()
        manifest = self.create("diagnostics/known.bin")
        entry = next(item for item in manifest.artifacts if item.path == "diagnostics/known.bin")
        self.assertEqual(3, entry.size_bytes)
        self.assertEqual(hashlib.sha256(b"abc").hexdigest(), entry.sha256)

    def test_file_mutated_during_hashing_is_rejected(self) -> None:
        target = self.write_artifact("diagnostics/mutable.bin", b"before")
        self.close()
        original_stream = manifest_module._stream_sha256

        def mutate(stream):
            digest = original_stream(stream)
            target.write_bytes(b"after-change")
            return digest

        with patch("edrbench.artifact_manifest._stream_sha256", side_effect=mutate):
            with self.assertRaisesRegex(ArtifactManifestError, "mutato"):
                self.create("diagnostics/mutable.bin")

    def test_inventory_change_during_generation_is_rejected(self) -> None:
        self.write_artifact("diagnostics/source.bin")
        self.close()
        original_hash = manifest_module._hash_file
        created = False

        def add_artifact(path, snapshot):
            nonlocal created
            result = original_hash(path, snapshot)
            if not created:
                created = True
                self.write_artifact("diagnostics/late.bin", b"late")
            return result

        with patch("edrbench.artifact_manifest._hash_file", side_effect=add_artifact):
            with self.assertRaisesRegex(ArtifactManifestError, "cambiato"):
                self.create()

    def test_temporary_residue_is_rejected(self) -> None:
        self.write_artifact("diagnostics/.artifact.123.tmp", b"partial")
        self.close()
        with self.assertRaisesRegex(ArtifactManifestError, "Temporary"):
            self.create()

    def test_reparse_point_is_rejected(self) -> None:
        target = self.write_artifact("diagnostics/link.bin")
        self.close()
        original = manifest_module._is_reparse_point

        def mark_target(path, file_stat):
            return path == target or original(path, file_stat)

        with patch("edrbench.artifact_manifest._is_reparse_point", side_effect=mark_target):
            with self.assertRaisesRegex(ArtifactManifestError, "reparse"):
                self.create()

    def test_existing_manifest_is_rejected_without_overwrite(self) -> None:
        self.close()
        manifest_path = self.run_directory / MANIFEST_FILENAME
        manifest_path.write_bytes(b"existing")
        with self.assertRaisesRegex(ArtifactManifestError, "esiste già"):
            self.create()
        self.assertEqual(b"existing", manifest_path.read_bytes())

    def test_publication_failure_removes_temporary(self) -> None:
        self.close()
        with patch("edrbench.artifact_manifest.os.link", side_effect=OSError("link failed")):
            with self.assertRaisesRegex(ArtifactManifestError, "Pubblicazione"):
                self.create()
        self.assertFalse((self.run_directory / MANIFEST_FILENAME).exists())
        self.assertEqual([], list(self.run_directory.glob(f".{MANIFEST_FILENAME}.*.tmp")))

    def test_verifier_passes_for_intact_manifest(self) -> None:
        self.write_artifact("diagnostics/intact.bin", b"intact")
        self.close()
        self.create("diagnostics/intact.bin")
        result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.PASS, result.status)
        self.assertEqual((), result.issues)

    def test_verifier_fails_after_artifact_modification(self) -> None:
        target = self.write_artifact("diagnostics/changed.bin", b"before")
        self.close()
        self.create("diagnostics/changed.bin")
        target.write_bytes(b"after")
        result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.FAIL, result.status)
        self.assertTrue(any("SHA256" in issue or "Dimensione" in issue for issue in result.issues))

    def test_verifier_fails_after_artifact_removal(self) -> None:
        target = self.write_artifact("diagnostics/removed.bin")
        self.close()
        self.create("diagnostics/removed.bin")
        target.unlink()
        result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.FAIL, result.status)
        self.assertTrue(any("mancanti" in issue for issue in result.issues))

    def test_verifier_fails_for_new_pre_revert_artifact(self) -> None:
        self.close()
        self.create()
        self.write_artifact("diagnostics/unsealed.bin", b"new")
        result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.FAIL, result.status)
        self.assertTrue(any("aggiuntivi" in issue for issue in result.issues))

    def test_post_revert_artifact_added_after_sealing_preserves_pre_revert_pass(self) -> None:
        self.close()
        self.create()
        self.write_artifact(
            "post_revert/post_revert_validation.json",
            b'{"status":"VALIDATED"}',
        )
        result = verify_artifacts_manifest(self.store, self.run.run_id)
        self.assertEqual(ManifestVerificationStatus.PASS, result.status)

    def test_post_revert_reparse_point_is_rejected(self) -> None:
        post_revert = self.run_directory / "post_revert"
        post_revert.mkdir()
        self.close()
        original = manifest_module._is_reparse_point

        def mark_post_revert(path, file_stat):
            return path == post_revert or original(path, file_stat)

        with patch(
            "edrbench.artifact_manifest._is_reparse_point",
            side_effect=mark_post_revert,
        ):
            with self.assertRaisesRegex(ArtifactManifestError, "reparse"):
                self.create()

    def test_closed_metadata_remains_unchanged_and_readable(self) -> None:
        self.close()
        metadata_path = self.run_directory / "run_metadata.json"
        original = metadata_path.read_bytes()
        self.create()
        self.assertEqual(original, metadata_path.read_bytes())
        loaded = self.store.load_run(self.run.run_id)
        self.assertIsNotNone(loaded.timeline.run_closed_at)
        payload = json.loads(metadata_path.read_text(encoding="utf-8"))
        self.assertIsNotNone(payload["timeline"]["run_closed_at"])


if __name__ == "__main__":
    unittest.main()
