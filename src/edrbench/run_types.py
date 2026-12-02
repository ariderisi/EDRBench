"""Define the scientific validity state shared by domain and outcome models.

``RunValidity`` is the shared persisted representation of overall Run validity.
Domain and outcome models use it to keep the same validity vocabulary.
"""

from enum import Enum


class RunValidity(str, Enum):
    """Represents the overall scientific validity of a Run."""

    PENDING = "PENDING"
    VALID = "VALID"
    INVALID = "INVALID"
