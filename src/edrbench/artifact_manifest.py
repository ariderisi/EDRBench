"""Create and verify a deterministic inventory of pre-revert Run artifacts.

The manifest records canonical paths, sizes, and SHA-256 digests for files that
were already collected. It binds those bytes but does not create evidence or
establish the semantic correctness of their contents.

Post-seal recovery is operational evidence, verified by its own recovery gate;
it must not extend or invalidate the immutable scientific inventory.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO, Literal, Self

from pydantic import Field, model_validator

from edrbench.models import NonEmptyString, RunId, StrictModel, UtcDateTime
from edrbench.storage import RunStore


MANIFEST_FILENAME = "artifacts_manifest.json"
MANIFEST_SCHEMA_VERSION = "1.0"
MANIFEST_SCOPE = "PRE_REVERT_EVIDENCE"
HASH_ALGORITHM = "SHA-256"
POST_REVERT_DIRECTORY = "post_revert"
FINAL_SEAL_DIRECTORY = "seal"
RECOVERY_DIRECTORY = "recovery"
HASH_CHUNK_SIZE = 1024 * 1024
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class ArtifactManifestError(RuntimeError):
    """Raised when the pre-revert artifact set cannot be inventoried safely."""


class ManifestVerificationStatus(str, Enum):
    """Represents the structured result of manifest verification."""

    PASS = "PASS"
    FAIL = "FAIL"


class ArtifactManifestEntry(StrictModel):
    """Represents one artifact path, size, and digest in the manifest."""

    path: NonEmptyString
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ArtifactManifest(StrictModel):
    """Represents the canonical pre-revert artifact inventory for a Run."""

    schema_version: Literal["1.0"] = MANIFEST_SCHEMA_VERSION
    run_id: RunId
    run_closed_at: UtcDateTime
    scope: Literal["PRE_REVERT_EVIDENCE"] = MANIFEST_SCOPE
    algorithm: Literal["SHA-256"] = HASH_ALGORITHM
    required_paths: tuple[NonEmptyString, ...]
    artifact_count: int = Field(ge=1)
    artifacts: tuple[ArtifactManifestEntry, ...]

    @model_validator(mode="after")
    def validate_canonical_content(self) -> Self:
        """Require canonical ordering, unique paths, and every required path."""

        required = tuple(str(path) for path in self.required_paths)
        paths = tuple(entry.path for entry in self.artifacts)
        for path in required + paths:
            try:
                canonical = _canonical_relative(path)
            except ArtifactManifestError as error:
                raise ValueError("Il manifest contiene un path non sicuro.") from error
            if canonical != path:
                raise ValueError("Il manifest contiene un path non canonicale.")
        if required != tuple(sorted(required)) or len(required) != len(set(required)):
            raise ValueError("required_paths deve essere ordinato e privo di duplicati.")
        if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
            raise ValueError("artifacts deve essere ordinato e privo di duplicati.")
        if self.artifact_count != len(self.artifacts):
            raise ValueError("artifact_count non coincide con artifacts.")
        if not set(required).issubset(paths):
            raise ValueError("Un required path non è presente negli artifact.")
        return self


class ArtifactManifestVerification(StrictModel):
    """Represents a manifest verdict with explicit verification issues."""

    status: ManifestVerificationStatus
    run_id: str
    issues: tuple[str, ...] = ()
    artifact_count: int = Field(default=0, ge=0)
    manifest: ArtifactManifest | None = None

    @model_validator(mode="after")
    def validate_status(self) -> Self:
        """Require no issues for PASS and at least one issue for FAIL."""

        if self.status is ManifestVerificationStatus.PASS and self.issues:
            raise ValueError("PASS non ammette issue.")
        if self.status is ManifestVerificationStatus.FAIL and not self.issues:
            raise ValueError("FAIL richiede almeno una issue.")
        return self


class _FileSnapshot(StrictModel):
    """Represents metadata used to detect concurrent replacement or mutation."""

    size: int
    mtime_ns: int
    device: int
    inode: int


def _snapshot(file_stat: os.stat_result) -> _FileSnapshot:
    """Convert a stat result into comparable file metadata."""

    return _FileSnapshot(
        size=file_stat.st_size,
        mtime_ns=file_stat.st_mtime_ns,
        device=file_stat.st_dev,
        inode=file_stat.st_ino,
    )


def _is_reparse_point(path: Path, file_stat: os.stat_result) -> bool:
    """Detect symlinks and the Windows reparse-point attribute."""

    attributes = getattr(file_stat, "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT)


def _is_framework_temporary(path: Path) -> bool:
    """Recognize temporary files produced by framework persistence helpers."""

    return path.name.startswith(".") and path.name.endswith(".tmp")


def _canonical_relative(value: str) -> str:
    """Canonicalize a relative POSIX path and reject escapes or reserved scopes."""

    if not isinstance(value, str) or not value.strip():
        raise ArtifactManifestError("Un required path è vuoto o non testuale.")
    windows = PureWindowsPath(value)
    normalized = value.replace("\\", "/")
    posix = PurePosixPath(normalized)
    if windows.is_absolute() or posix.is_absolute() or windows.drive or windows.root:
        raise ArtifactManifestError("I required path devono essere relativi alla Run.")
    if any(part in {"", ".", ".."} for part in posix.parts):
        raise ArtifactManifestError("I required path non ammettono traversal o segmenti vuoti.")
    canonical = posix.as_posix()
    if canonical == MANIFEST_FILENAME or posix.parts[0] in {
        POST_REVERT_DIRECTORY,
        FINAL_SEAL_DIRECTORY,
        RECOVERY_DIRECTORY,
    }:
        raise ArtifactManifestError("Il required path appartiene a uno scope escluso.")
    return canonical


def _inventory(
    run_directory: Path,
    *,
    allow_post_revert_content: bool,
) -> dict[str, _FileSnapshot]:
    """Inventory pre-revert artifacts while enforcing the post-revert boundary."""

    root = run_directory.absolute()
    try:
        root_stat = os.lstat(root)
    except OSError as error:
        raise ArtifactManifestError("Directory Run non ispezionabile.") from error
    if _is_reparse_point(root, root_stat) or not stat.S_ISDIR(root_stat.st_mode):
        raise ArtifactManifestError("La directory Run è un reparse point o non è regolare.")
    inventory: dict[str, _FileSnapshot] = {}

    def visit(directory: Path, relative_parts: tuple[str, ...]) -> None:
        """Visit one directory level and reject unsupported filesystem objects."""

        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda item: item.name)
        except OSError as error:
            raise ArtifactManifestError(f"Directory evidence non leggibile: {directory}.") from error
        for item in entries:
            path = Path(item.path)
            relative = relative_parts + (item.name,)
            try:
                item_stat = os.lstat(path)
            except OSError as error:
                raise ArtifactManifestError(f"Artifact non ispezionabile: {path}.") from error
            if _is_reparse_point(path, item_stat):
                raise ArtifactManifestError(f"Symlink o reparse point non ammesso: {path}.")
            if _is_framework_temporary(path):
                raise ArtifactManifestError(f"Temporary residuo nel pre-revert evidence set: {path}.")
            if stat.S_ISDIR(item_stat.st_mode):
                if len(relative) == 1 and item.name in {
                    POST_REVERT_DIRECTORY,
                    FINAL_SEAL_DIRECTORY,
                    RECOVERY_DIRECTORY,
                }:
                    if not allow_post_revert_content:
                        try:
                            with os.scandir(path) as excluded_entries:
                                if next(excluded_entries, None) is not None:
                                    raise ArtifactManifestError(
                                        f"{item.name} deve essere vuota durante il sealing."
                                    )
                        except ArtifactManifestError:
                            raise
                        except OSError as error:
                            raise ArtifactManifestError(
                                f"Directory {item.name} non ispezionabile."
                            ) from error
                    continue
                visit(path, relative)
            elif stat.S_ISREG(item_stat.st_mode):
                canonical = PurePosixPath(*relative).as_posix()
                if canonical == MANIFEST_FILENAME:
                    continue
                inventory[canonical] = _snapshot(item_stat)
            else:
                raise ArtifactManifestError(f"Tipo filesystem non ammesso: {path}.")

    visit(root, ())
    return dict(sorted(inventory.items()))


def _stream_sha256(stream: BinaryIO) -> str:
    """Calculate SHA-256 from a binary stream."""

    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(HASH_CHUNK_SIZE), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _hash_file(path: Path, expected: _FileSnapshot) -> tuple[int, str]:
    """Hash a file and reject replacement or mutation during the read."""

    try:
        before_path = os.lstat(path)
        if _is_reparse_point(path, before_path) or not stat.S_ISREG(before_path.st_mode):
            raise ArtifactManifestError(f"Artifact non regolare o reparse point: {path}.")
        if _snapshot(before_path) != expected:
            raise ArtifactManifestError(f"Artifact mutato prima dell'hashing: {path}.")
        with path.open("rb") as stream:
            before_handle = os.fstat(stream.fileno())
            if _snapshot(before_handle) != expected:
                raise ArtifactManifestError(f"Artifact sostituito durante l'apertura: {path}.")
            digest = _stream_sha256(stream)
            after_handle = os.fstat(stream.fileno())
        after_path = os.lstat(path)
    except ArtifactManifestError:
        raise
    except OSError as error:
        raise ArtifactManifestError(f"Artifact non leggibile: {path}.") from error
    if _snapshot(after_handle) != expected or _snapshot(after_path) != expected:
        raise ArtifactManifestError(f"Artifact mutato durante l'hashing: {path}.")
    return expected.size, digest


def _write_manifest_no_overwrite(path: Path, manifest: ArtifactManifest) -> None:
    """Publish the manifest atomically without replacing an existing file."""

    payload = manifest.model_dump_json(indent=2) + "\n"
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{MANIFEST_FILENAME}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(payload)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.link(temporary_path, path)
        temporary_path.unlink()
    except FileExistsError as error:
        raise ArtifactManifestError("artifacts_manifest.json esiste già.") from error
    except OSError as error:
        raise ArtifactManifestError("Pubblicazione atomica del manifest non riuscita.") from error
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def create_artifacts_manifest(
    store: RunStore,
    run_id: str,
    required_paths: tuple[str, ...],
) -> ArtifactManifest:
    """Create and publish a write-once manifest for a closed Run."""

    if not isinstance(store, RunStore):
        raise TypeError("store deve essere un RunStore.")
    run = store.load_run(run_id)
    if run.timeline.run_closed_at is None:
        raise ArtifactManifestError("La Run deve essere chiusa prima del manifest.")
    run_directory = store.run_path(run_id).absolute()
    manifest_path = run_directory / MANIFEST_FILENAME
    if os.path.lexists(manifest_path):
        raise ArtifactManifestError("artifacts_manifest.json esiste già.")

    canonical_required = tuple(sorted(_canonical_relative(path) for path in required_paths))
    if len(canonical_required) != len(set(canonical_required)):
        raise ArtifactManifestError("required_paths contiene duplicati canonicali.")
    if "run_metadata.json" not in canonical_required:
        raise ArtifactManifestError("required_paths deve includere run_metadata.json.")

    initial = _inventory(run_directory, allow_post_revert_content=False)
    missing = sorted(set(canonical_required) - set(initial))
    if missing:
        raise ArtifactManifestError(f"Required artifact mancanti: {', '.join(missing)}.")

    artifacts = []
    for relative, snapshot in initial.items():
        size, digest = _hash_file(run_directory / Path(*PurePosixPath(relative).parts), snapshot)
        artifacts.append(ArtifactManifestEntry(path=relative, size_bytes=size, sha256=digest))
    if _inventory(run_directory, allow_post_revert_content=False) != initial:
        raise ArtifactManifestError("L'evidence set è cambiato durante la generazione.")

    manifest = ArtifactManifest(
        run_id=run.run_id,
        run_closed_at=run.timeline.run_closed_at,
        required_paths=canonical_required,
        artifact_count=len(artifacts),
        artifacts=tuple(artifacts),
    )
    _write_manifest_no_overwrite(manifest_path, manifest)
    return manifest


def _failed(run_id: str, issues: list[str], manifest: ArtifactManifest | None = None) -> ArtifactManifestVerification:
    """Build a deterministic failed verification result."""

    return ArtifactManifestVerification(
        status=ManifestVerificationStatus.FAIL,
        run_id=run_id,
        issues=tuple(issues),
        artifact_count=0 if manifest is None else manifest.artifact_count,
        manifest=manifest,
    )


def verify_artifacts_manifest(store: RunStore, run_id: str) -> ArtifactManifestVerification:
    """Verify manifest identity, inventory completeness, sizes, and digests."""

    if not isinstance(store, RunStore):
        raise TypeError("store deve essere un RunStore.")
    issues: list[str] = []
    try:
        run = store.load_run(run_id)
    except Exception as error:
        return _failed(run_id, [f"Run non caricabile: {type(error).__name__}."])
    if run.timeline.run_closed_at is None:
        return _failed(run_id, ["La Run non è chiusa."])
    run_directory = store.run_path(run_id)
    manifest_path = run_directory / MANIFEST_FILENAME
    try:
        manifest_stat = os.lstat(manifest_path)
        if _is_reparse_point(manifest_path, manifest_stat) or not stat.S_ISREG(manifest_stat.st_mode):
            return _failed(run_id, ["Il manifest non è un file regolare."])
        manifest = ArtifactManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    except Exception as error:
        return _failed(run_id, [f"Manifest non valido o non leggibile: {type(error).__name__}."])

    if manifest.run_id != run.run_id:
        issues.append("Il run_id del manifest non coincide con la Run.")
    if manifest.run_closed_at != run.timeline.run_closed_at:
        issues.append("run_closed_at del manifest non coincide con la Run.")
    try:
        current = _inventory(run_directory, allow_post_revert_content=True)
    except ArtifactManifestError as error:
        return _failed(run_id, [str(error)], manifest)
    declared = {entry.path: entry for entry in manifest.artifacts}
    missing = sorted(set(declared) - set(current))
    extra = sorted(set(current) - set(declared))
    if missing:
        issues.append(f"Artifact dichiarati mancanti: {', '.join(missing)}.")
    if extra:
        issues.append(f"Artifact aggiuntivi non dichiarati: {', '.join(extra)}.")
    required_missing = sorted(set(manifest.required_paths) - set(current))
    if required_missing:
        issues.append(f"Required artifact mancanti: {', '.join(required_missing)}.")

    for relative in sorted(set(declared) & set(current)):
        entry = declared[relative]
        try:
            size, digest = _hash_file(
                run_directory / Path(*PurePosixPath(relative).parts), current[relative]
            )
        except ArtifactManifestError as error:
            issues.append(str(error))
            continue
        if size != entry.size_bytes:
            issues.append(f"Dimensione non coerente: {relative}.")
        if digest != entry.sha256:
            issues.append(f"SHA256 non coerente: {relative}.")
    try:
        if _inventory(run_directory, allow_post_revert_content=True) != current:
            issues.append("L'evidence set è cambiato durante la verifica.")
    except ArtifactManifestError as error:
        issues.append(str(error))
    if issues:
        return _failed(run_id, issues, manifest)
    return ArtifactManifestVerification(
        status=ManifestVerificationStatus.PASS,
        run_id=run_id,
        artifact_count=manifest.artifact_count,
        manifest=manifest,
    )
