"""Own filesystem layout and persistent metadata for canonical Runs.

The module protects persisted scientific identity, permits validated mutation
only while a current-schema Run is open, and publishes complete metadata through
same-directory atomic replacement. It does not provide concurrent-writer
serialization or stronger crash-durability guarantees beyond its explicit
filesystem operations.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import TypeAdapter

from edrbench.models import RUN_SCHEMA_VERSION, Run, RunId


RUN_METADATA_FILENAME = "run_metadata.json"
RUN_DIRECTORIES = (
    "execution",
    "callback",
    "telemetry/sysmon",
    "telemetry/wazuh",
    "performance",
    "logs",
    "diagnostics",
    "correlation",
)
RUN_ID_ADAPTER = TypeAdapter(RunId)
_IMMUTABLE_RUN_FIELDS = frozenset(
    {
        "schema_version",
        "run_id",
        "created_at_utc",
        "framework",
        "experiment",
        "sample",
        "baseline",
        "edr",
    }
)


class RunIdentityMismatchError(ValueError):
    """Report an attempted change to persisted scientific Run identity."""


class RunSchemaReadOnlyError(ValueError):
    """Report mutation or persistence attempted with a non-current Run schema."""


class RunClosedError(RuntimeError):
    """Report mutation or repeated closure attempted after a Run is closed."""


def _require_current_run_schema(run: Run) -> None:
    """Require the current Run schema before any mutating persistence operation."""

    if run.schema_version != RUN_SCHEMA_VERSION:
        raise RunSchemaReadOnlyError(
            f"Lo schema Run {run.schema_version!r} è disponibile in sola lettura; "
            f"lo schema corrente è {RUN_SCHEMA_VERSION!r}."
        )


def generate_run_id() -> str:
    """Generate a domain-valid Run ID from UTC time and a random UUID suffix.

    Uniqueness is probabilistic here; exclusive Run-directory creation remains the
    filesystem collision barrier.
    """

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    suffix = uuid4().hex[:8].upper()
    return f"RUN-{timestamp}-{suffix}"


def validate_updated_run(current: Run, changes: Mapping[str, Any]) -> Run:
    """Build a revalidated runtime update without mutating the original Run.

    Only an open Run using the current schema may be updated. Identity fields are
    forbidden in the patch even when their proposed value would be unchanged.
    Mappings are merged recursively, while other values are replaced, and the
    complete result is reconstructed through ``Run.model_validate``.

    Raises:
        RunSchemaReadOnlyError: If the Run does not use the current schema.
        RunClosedError: If the Run is already closed.
        RunIdentityMismatchError: If the patch contains an identity field.
        pydantic.ValidationError: If the resulting Run violates domain invariants.
    """

    _require_current_run_schema(current)
    if current.timeline.run_closed_at is not None:
        raise RunClosedError("Una Run chiusa non può essere aggiornata.")
    immutable_changes = _IMMUTABLE_RUN_FIELDS.intersection(changes)
    if immutable_changes:
        fields = ", ".join(sorted(immutable_changes))
        raise RunIdentityMismatchError(f"Campi identitari non modificabili: {fields}")
    data = current.model_dump(mode="python")
    merged_data = _merge_patch(data, changes)
    return Run.model_validate(merged_data)


def _merge_patch(current: Mapping[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge mappings while replacing all other values.

    Deep copies prevent the patch from mutating structures owned by the source Run;
    sequences are replaced rather than implicitly concatenated.
    """

    merged = deepcopy(dict(current))
    for key, patch_value in patch.items():
        current_value = merged.get(key)
        if isinstance(current_value, Mapping) and isinstance(patch_value, Mapping):
            merged[key] = _merge_patch(current_value, patch_value)
        else:
            merged[key] = deepcopy(patch_value)
    return merged


def _identity_mismatches(persisted: Run, candidate: Run) -> tuple[str, ...]:
    """Return persisted scientific-identity fields that differ in a candidate Run."""

    return tuple(
        field
        for field in sorted(_IMMUTABLE_RUN_FIELDS)
        if getattr(persisted, field) != getattr(candidate, field)
    )


def _write_run_atomic(run: Run, destination: Path) -> Path:
    """Publish validated Run metadata through same-directory atomic replacement.

    The complete JSON is written to a temporary file, flushed and fsynced, then
    committed with ``os.replace``. A failed publication removes the temporary file
    when possible and leaves an existing destination untouched. This helper does
    not fsync the parent directory or serialize concurrent writers.
    """

    payload = run.model_dump_json(indent=2) + "\n"
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=destination.parent,
            prefix=f".{RUN_METADATA_FILENAME}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(payload)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, destination)
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    return destination


class RunStore:
    """Manage canonical Run directories and metadata under one configured root.

    Run creation is exclusive and uses compensating rollback for a partially
    created directory. Metadata publication uses atomic replacement, persisted
    scientific identity is immutable, legacy schemas remain readable but
    non-mutable, and ``close_run`` owns the only OPEN-to-CLOSED transition.

    The store does not coordinate concurrent writers.
    """

    def __init__(self, root: str | Path = "results") -> None:
        """Bind the store to a results root without creating filesystem state."""

        self.root = Path(root)

    def run_path(self, run_id: str) -> Path:
        """Return the canonical Run directory after validating the complete Run ID."""

        # Domain validation prevents path traversal without duplicating the Run ID grammar.
        run_id_value = RUN_ID_ADAPTER.validate_python(run_id)
        return self.root / run_id_value

    def create_run(self, run: Run) -> Path:
        """Create the canonical Run directory exclusively and persist initial metadata.

        Only the current schema is accepted, and schema validation precedes filesystem
        creation. A failure after this invocation creates the Run directory triggers
        compensating removal of that directory only. If rollback also fails, both
        failures are preserved in an ``ExceptionGroup``.

        Raises:
            RunSchemaReadOnlyError: If the Run does not use the current schema.
        """

        _require_current_run_schema(run)
        run_directory = self.run_path(run.run_id)
        self.root.mkdir(parents=True, exist_ok=True)
        run_directory_created = False
        try:
            run_directory.mkdir(exist_ok=False)
            run_directory_created = True
            for relative_directory in RUN_DIRECTORIES:
                (run_directory / relative_directory).mkdir(parents=True, exist_ok=False)
            self.save_run(run)
        except Exception as creation_error:
            if run_directory_created:
                try:
                    shutil.rmtree(run_directory)
                except Exception as cleanup_error:
                    raise ExceptionGroup(
                        "Creazione Run fallita e rollback della directory non riuscito.",
                        [creation_error, cleanup_error],
                    ) from creation_error
            raise
        return run_directory

    def save_run(self, run: Run) -> Path:
        """Atomically replace metadata for an existing open current-schema Run.

        Existing metadata is revalidated before publication and its scientific identity
        must match the candidate. The complete JSON is published through the internal
        same-directory replacement helper. Closed Runs and caller-created OPEN-to-CLOSED
        transitions are rejected; ``close_run`` owns closure.

        Raises:
            RunSchemaReadOnlyError: If the Run does not use the current schema.
            RunClosedError: If the candidate or persisted Run is closed.
            RunIdentityMismatchError: If persisted scientific identity differs.
            FileNotFoundError: If the canonical Run directory does not exist.
        """

        if not isinstance(run, Run):
            raise TypeError("save_run richiede un oggetto Run validato.")
        _require_current_run_schema(run)
        if run.timeline.run_closed_at is not None:
            raise RunClosedError(
                "La transizione OPEN → CLOSED è consentita soltanto tramite close_run()."
            )
        run_directory = self.run_path(run.run_id)
        if not run_directory.is_dir():
            raise FileNotFoundError(f"Directory Run inesistente: {run_directory}")

        destination = run_directory / RUN_METADATA_FILENAME
        if destination.exists():
            persisted = Run.model_validate_json(destination.read_text(encoding="utf-8"))
            if persisted.timeline.run_closed_at is not None:
                raise RunClosedError("run_metadata.json è già chiuso e non modificabile.")
            mismatches = _identity_mismatches(persisted, run)
            if mismatches:
                fields = ", ".join(mismatches)
                raise RunIdentityMismatchError(
                    f"Identità Run incompatibile con il metadata persistito: {fields}"
                )
        return _write_run_atomic(run, destination)

    def close_run(
        self,
        run_id: str,
        closed_at: datetime | None = None,
    ) -> Run:
        """Perform and atomically persist the only allowed OPEN-to-CLOSED transition."""

        current = self.load_run(run_id)
        _require_current_run_schema(current)
        if current.timeline.run_closed_at is not None:
            raise RunClosedError("La Run è già chiusa.")
        closure_time = closed_at if closed_at is not None else datetime.now(timezone.utc)
        closed = validate_updated_run(
            current,
            {"timeline": {"run_closed_at": closure_time}},
        )
        destination = self.run_path(run_id) / RUN_METADATA_FILENAME
        _write_run_atomic(closed, destination)
        return closed

    def load_run(self, run_id: str) -> Run:
        """Load and fully validate current or read-only legacy UTF-8 Run metadata."""

        metadata_path = self.run_path(run_id) / RUN_METADATA_FILENAME
        payload = metadata_path.read_text(encoding="utf-8")
        return Run.model_validate_json(payload)
