"""SCIM patch application primitives."""

from .apply import (
    apply_op,
    apply_patch,
    check_filter,
    check_path,
    check_readonly,
    parse_patch,
    patch_batch,
    validate_patch,
)

__all__ = [
    "apply_op",
    "apply_patch",
    "check_filter",
    "check_path",
    "check_readonly",
    "parse_patch",
    "patch_batch",
    "validate_patch",
]

__version__ = "0.1.0"