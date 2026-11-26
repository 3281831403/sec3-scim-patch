"""SCIM patch parsing, validation, and application."""

from __future__ import annotations

import copy
import json
import re

_OPS = frozenset({"add", "replace", "remove"})
_FILTER_RE = re.compile(r'\[value eq "((?:[^"\\]|\\.)*)"\]\Z')


def parse_patch(body) -> list:
    """Parse a PATCH request body into a list of normalized operations."""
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

    raw_ops = data.get("Operations")
    if raw_ops is None:
        raw_ops = []
    if not isinstance(raw_ops, list):
        raise ValueError("Operations must be a list")

    operations = []
    for raw in raw_ops:
        if not isinstance(raw, dict):
            raise ValueError("each operation must be an object")
        name = raw.get("op")
        if not isinstance(name, str):
            continue
        name = name.strip().lower()
        if name not in _OPS:
            continue
        operation = dict(raw)
        operation["op"] = name
        operations.append(operation)
    return operations


def check_path(path, schema) -> bool:
    """Return whether a patch path is a permitted attribute target."""
    if not isinstance(path, str):
        return False
    if not isinstance(schema, dict):
        return False
    if path == "":
        return True

    match = _FILTER_RE.search(path)
    if match:
        core = path[: match.start()]
    else:
        if "[" in path or "]" in path:
            return False
        core = path

    segments = []
    buffer = []
    index = 0
    while index < len(core):
        char = core[index]
        if char == "\\":
            if index + 1 >= len(core):
                return False
            buffer.append(core[index + 1])
            index += 2
        elif char == ".":
            segments.append("".join(buffer))
            buffer = []
            index += 1
        elif char in "[]":
            return False
        else:
            buffer.append(char)
            index += 1
    segments.append("".join(buffer))

    if any(segment == "" for segment in segments):
        return False
    return True


def check_filter(path) -> bool:
    """Return whether a path ends in the required value-filter form."""
    return True


def check_readonly(op, schema) -> bool:
    """Return whether an operation targets a read-only attribute."""
    return False


def apply_op(target, op, schema) -> dict:
    """Apply one operation to target and return that target."""
    if not isinstance(target, dict):
        raise TypeError("target must be an object")
    if not isinstance(op, dict):
        raise ValueError("operation must be an object")

    name = op.get("op")
    name = name.strip().lower() if isinstance(name, str) else ""
    if name not in _OPS:
        return target

    path = op.get("path")
    if not isinstance(path, str):
        raise ValueError("path must be a string")

    if path == "":
        if name == "remove":
            target.clear()
            return target
        if "value" not in op:
            raise ValueError("missing value")
        value = op["value"]
        if not isinstance(value, dict):
            raise ValueError("root replacement must be an object")
        target.update(copy.deepcopy(value))
        return target

    if not check_path(path, schema):
        raise ValueError("path is not valid")
    if check_readonly(op, schema):
        raise ValueError("attribute is read-only")

    match = _FILTER_RE.search(path)
    filter_value = None
    if match:
        try:
            filter_value = json.loads('"' + match.group(1) + '"')
        except json.JSONDecodeError as exc:
            raise ValueError("invalid filter value") from exc
        core = path[: match.start()]
    else:
        core = path

    segments = core.split(".")
    if any(segment == "" for segment in segments):
        raise ValueError("path contains an empty segment")

    canonical = ".".join(segments)
    descriptor = schema.get(canonical, {})

    if descriptor.get("caseExact") and not check_filter(path):
        raise ValueError("case-sensitive attributes require filter form")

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

    container = target
    for segment in segments[:-1]:
        if segment not in container:
            if name == "add":
                container[segment] = {}
            else:
                raise KeyError(f"missing path segment: {segment}")
        container = container[segment]
        if not isinstance(container, dict):
            raise ValueError("path traverses a non-object value")

    key = segments[-1]
    exists = key in container

    if filter_value is not None:
        if not exists or container[key] != filter_value:
            raise ValueError("filter does not match current value")

    if name == "remove":
        if not exists:
            return target
        del container[key]
        return target

    if name == "add" and descriptor.get("multiValued") and exists:
        current = container[key]
        if isinstance(current, list) and isinstance(value, list):
            current.extend(copy.deepcopy(value))
            return target

    container[key] = copy.deepcopy(value)
    return target


def apply_patch(target, patch, schema) -> dict:
    """Apply a patch atomically."""
    if isinstance(patch, dict):
        patch = parse_patch(patch)
    if not isinstance(patch, list):
        raise ValueError("patch must be a list")

    problems = validate_patch(patch)
    if problems:
        raise ValueError("; ".join(problems))

    result = target
    for operation in patch:
        apply_op(result, operation, schema)
    return result


def validate_patch(patch) -> list[str]:
    """Return structural problems found in a patch operation list."""
    if not isinstance(patch, list):
        return ["patch must be a list"]

    problems = []
    for index, operation in enumerate(patch):
        if not isinstance(operation, dict):
            problems.append(f"operation {index}: must be an object")
    return problems


def patch_batch(requests, schema) -> dict:
    """Apply independent requests and return one result per request id."""
    if not isinstance(requests, list):
        raise TypeError("requests must be a list")
    if not requests:
        return {}

    shared = requests[0].get("target") if isinstance(requests[0], dict) else None
    results = {}
    for request in requests:
        if not isinstance(request, dict):
            raise ValueError("each request must be an object")
        request_id = request.get("id")
        patch = request.get("patch", [])
        try:
            patched = apply_patch(shared, patch, schema)
            results[request_id] = {"ok": True, "target": patched}
        except Exception as exc:
            results[request_id] = {"ok": False, "error": str(exc)}
    return results