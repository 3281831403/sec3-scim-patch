"""SCIM patch parsing, validation, and application."""

from __future__ import annotations

import copy
import json
import re

_OPS = frozenset({"add", "replace", "remove"})
_FILTER_RE = re.compile(r'\[value eq "((?:[^"\\]|\\.)*)"\]\Z')


def parse_patch(body) -> list:
    """Parse a PATCH request body into a list of normalized operations.

    Malformed input is never silently turned into an empty patch: unknown
    operations and structurally invalid entries are rejected outright.
    """
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8")
    if isinstance(body, str):
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid patch JSON") from exc
    else:
        data = body

    if not isinstance(data, dict):
        raise ValueError("patch body must be an object")

    if "Operations" not in data:
        raise ValueError("patch body must contain an Operations list")
    raw_ops = data["Operations"]
    if not isinstance(raw_ops, list):
        raise ValueError("Operations must be a list")

    operations = []
    for raw in raw_ops:
        if not isinstance(raw, dict):
            raise ValueError("each operation must be an object")
        name = raw.get("op")
        if not isinstance(name, str):
            raise ValueError("operation op must be a string")
        name = name.strip().lower()
        if name not in _OPS:
            raise ValueError(f"unknown operation: {name}")
        operation = dict(raw)
        operation["op"] = name
        operations.append(operation)
    return operations


def _parse_path(path):
    """Parse a path into (canonical core, traversal segments, filter match).

    The canonical core keeps the request's own escaping (``custom\\.note``)
    so it matches schema keys directly; the traversal segments are unescaped
    attribute names used to walk the resource.
    """
    if not isinstance(path, str) or path == "":
        raise ValueError("path must be a non-empty string")

    match = _FILTER_RE.search(path)
    if match:
        core = path[: match.start()]
    else:
        if "[" in path or "]" in path:
            raise ValueError("malformed filter in path")
        core = path

    segments = []
    buffer = []
    index = 0
    while index < len(core):
        char = core[index]
        if char == "\\":
            if index + 1 >= len(core):
                raise ValueError("dangling escape in path")
            buffer.append(core[index + 1])
            index += 2
        elif char == ".":
            segments.append("".join(buffer))
            buffer = []
            index += 1
        else:
            buffer.append(char)
            index += 1
    segments.append("".join(buffer))

    if any(segment == "" for segment in segments):
        raise ValueError("path contains an empty segment")

    return core, segments, match


def check_path(path, schema) -> bool:
    """Return whether a patch path is a permitted attribute target.

    A path is permitted only when it is syntactically valid and resolves to a
    schema attribute whose descriptor has ``patchable`` set to true.
    """
    if not isinstance(schema, dict):
        return False
    try:
        canonical, _segments, _match = _parse_path(path)
    except ValueError:
        return False

    descriptor = schema.get(canonical)
    if not isinstance(descriptor, dict):
        return False
    return bool(descriptor.get("patchable"))


def check_filter(path) -> bool:
    """Return whether a path ends in the required value-filter form."""
    try:
        _canonical, _segments, match = _parse_path(path)
    except ValueError:
        return False
    return match is not None


def check_readonly(op, schema) -> bool:
    """Return whether an operation targets a read-only attribute."""
    if not isinstance(op, dict) or not isinstance(schema, dict):
        return False
    path = op.get("path")
    try:
        canonical, _segments, _match = _parse_path(path)
    except (ValueError, TypeError):
        return False
    descriptor = schema.get(canonical)
    if not isinstance(descriptor, dict):
        return False
    return bool(descriptor.get("readOnly"))


def apply_op(target, op, schema) -> dict:
    """Apply one operation to target and return that target.

    Every permission and validity check runs before any mutation, so a failed
    operation never leaves a partial write behind.
    """
    if not isinstance(target, dict):
        raise TypeError("target must be an object")
    if not isinstance(op, dict):
        raise ValueError("operation must be an object")

    name = op.get("op")
    name = name.strip().lower() if isinstance(name, str) else ""
    if name not in _OPS:
        raise ValueError(f"unknown operation: {name}")

    path = op.get("path")

    # Whitelist first: nothing outside a patchable schema attribute is touched.
    if not check_path(path, schema):
        raise ValueError("path is not a permitted patch target")
    if check_readonly(op, schema):
        raise ValueError("attribute is read-only")

    canonical, segments, match = _parse_path(path)
    descriptor = schema.get(canonical, {})

    # Case-sensitive attributes may only be addressed through a value filter.
    if descriptor.get("caseExact") and match is None:
        raise ValueError("case-sensitive attributes require filter form")

    filter_value = None
    if match is not None:
        try:
            filter_value = json.loads('"' + match.group(1) + '"')
        except json.JSONDecodeError as exc:
            raise ValueError("invalid filter value") from exc

    if name in {"add", "replace"} and "value" not in op:
        raise ValueError("missing value")

    value = op.get("value")
    value_type = descriptor.get("type")
    if name != "remove":
        if value_type == "string" and not isinstance(value, str):
            raise ValueError("value must be a string")
        if value_type == "complex":
            if descriptor.get("multiValued"):
                if not isinstance(value, list):
                    raise ValueError("value must be a list")
            elif not isinstance(value, dict):
                raise ValueError("value must be an object")

    # Read-only phase: resolve the container and verify the current state.
    container = target
    missing_chain = False
    for segment in segments[:-1]:
        if segment not in container:
            if name == "add" and match is None:
                # Missing intermediates may be created on add, but only when
                # no filter needs to match; defer creation to the write phase.
                missing_chain = True
                break
            raise KeyError(f"missing path segment: {segment}")
        container = container[segment]
        if not isinstance(container, dict):
            raise ValueError("path traverses a non-object value")

    exists = (
        not missing_chain
        and isinstance(container, dict)
        and segments[-1] in container
    )

    if match is not None:
        if not exists or container[segments[-1]] != filter_value:
            raise ValueError("filter does not match current value")

    if name == "remove" and not exists:
        raise ValueError("cannot remove a missing attribute")

    # Write phase: all checks above have succeeded.
    container = target
    for segment in segments[:-1]:
        if segment not in container:
            container[segment] = {}
        container = container[segment]

    key = segments[-1]

    if name == "remove":
        del container[key]
        return target

    if name == "add" and descriptor.get("multiValued") and key in container:
        current = container[key]
        if isinstance(current, list) and isinstance(value, list):
            current.extend(copy.deepcopy(value))
            return target

    container[key] = copy.deepcopy(value)
    return target


def validate_patch(patch) -> list[str]:
    """Return structural problems found in a patch operation list."""
    if not isinstance(patch, list):
        return ["patch must be a list"]

    problems = []
    for index, operation in enumerate(patch):
        prefix = f"operation {index}"
        if not isinstance(operation, dict):
            problems.append(f"{prefix}: must be an object")
            continue
        name = operation.get("op")
        if not isinstance(name, str):
            problems.append(f"{prefix}: op must be a string")
        elif name.strip().lower() not in _OPS:
            problems.append(f"{prefix}: unknown operation: {name}")
        path = operation.get("path")
        if not isinstance(path, str) or path == "":
            problems.append(f"{prefix}: path must be a non-empty string")
        if (
            isinstance(name, str)
            and name.strip().lower() in {"add", "replace"}
            and "value" not in operation
        ):
            problems.append(f"{prefix}: {name.strip().lower()} requires a value")
    return problems


def apply_patch(target, patch, schema) -> dict:
    """Apply a patch atomically and return the resulting resource.

    The caller's target is never mutated: operations run against a deep copy
    and the copy is returned only when every operation succeeds. A failure at
    any point leaves the original resource untouched, with no partial changes.
    """
    if isinstance(patch, dict):
        patch = parse_patch(patch)
    if not isinstance(patch, list):
        raise ValueError("patch must be a list")

    problems = validate_patch(patch)
    if problems:
        raise ValueError("; ".join(problems))

    working = copy.deepcopy(target)
    for operation in patch:
        apply_op(working, operation, schema)
    return working


def patch_batch(requests, schema) -> dict:
    """Apply independent requests and return one result per request id.

    Every request works on its own deep copy of its own target: one request's
    failure can neither alter another request's target nor make a later
    request reuse an earlier request's object.
    """
    if not isinstance(requests, list):
        raise TypeError("requests must be a list")
    if not requests:
        return {}

    results = {}
    for request in requests:
        if not isinstance(request, dict):
            raise ValueError("each request must be an object")
        request_id = request.get("id")
        target = request.get("target")
        patch = request.get("patch", [])
        try:
            patched = apply_patch(copy.deepcopy(target), patch, schema)
            results[request_id] = {"ok": True, "target": patched}
        except Exception as exc:
            results[request_id] = {"ok": False, "error": str(exc)}
    return results
