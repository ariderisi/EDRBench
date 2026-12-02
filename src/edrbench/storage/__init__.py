"""Expose the public Run-storage API.

The facade provides RunStore, Run ID generation, validated runtime updates, and
the exported identity/schema errors without exposing filesystem implementation
details. Persistence ownership remains in ``edrbench.storage.run_store``.
"""

from .run_store import (
    RunIdentityMismatchError,
    RunSchemaReadOnlyError,
    RunStore,
    generate_run_id,
    validate_updated_run,
)

__all__ = [
    "RunIdentityMismatchError",
    "RunSchemaReadOnlyError",
    "RunStore",
    "generate_run_id",
    "validate_updated_run",
]
