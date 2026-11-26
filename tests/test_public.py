import pytest

from scimp import apply_op, apply_patch, check_path, parse_patch, patch_batch

SCHEMA = {
    "userName": {
        "type": "string",
        "caseExact": True,
        "readOnly": False,
        "patchable": True,
    },
    "displayName": {
        "type": "string",
        "caseExact": False,
        "readOnly": False,
        "patchable": True,
    },
    "name.givenName": {
        "type": "string",
        "caseExact": False,
        "readOnly": False,
        "patchable": True,
    },
    "name.familyName": {
        "type": "string",
        "caseExact": False,
        "readOnly": False,
        "patchable": True,
    },
    "externalId": {
        "type": "string",
        "caseExact": True,
        "readOnly": False,
        "patchable": True,
    },
    "id": {
        "type": "string",
        "caseExact": True,
        "readOnly": True,
        "patchable": True,
    },
    "roles": {
        "type": "complex",
        "multiValued": True,
        "caseExact": False,
        "readOnly": False,
        "patchable": False,
    },
    r"custom\.note": {
        "type": "string",
        "caseExact": False,
        "readOnly": False,
        "patchable": True,
    },
}


def test_parse_patch_operations():
    body = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            {"op": "replace", "path": "displayName", "value": "New Name"},
            {"op": "remove", "path": "externalId"},
        ],
    }
    operations = parse_patch(body)
    assert [operation["op"] for operation in operations] == ["replace", "remove"]
    assert operations[0]["path"] == "displayName"
    assert operations[0]["value"] == "New Name"

    with pytest.raises(ValueError):
        parse_patch(
            {
                "Operations": [
                    {"op": "toggle", "path": "displayName", "value": "New Name"}
                ]
            }
        )


def test_path_whitelist_blocks_roles():
    assert check_path("displayName", SCHEMA)
    assert check_path("name.givenName", SCHEMA)
    assert check_path(r"custom\.note", SCHEMA)
    assert not check_path("roles", SCHEMA)
    assert not check_path("", SCHEMA)


def test_apply_single_operation():
    target = {"displayName": "Old Name", "id": "user-1", "userName": "alice"}
    returned = apply_op(
        target,
        {"op": "replace", "path": "displayName", "value": "New Name"},
        SCHEMA,
    )
    assert returned is target
    assert target["displayName"] == "New Name"

    with pytest.raises(ValueError):
        apply_op(
            target,
            {"op": "replace", "path": "id", "value": "user-2"},
            SCHEMA,
        )
    assert target["id"] == "user-1"


def test_apply_patch_is_atomic():
    target = {"displayName": "Old Name", "userName": "alice"}
    original = dict(target)
    patch = [
        {"op": "replace", "path": "displayName", "value": "New Name"},
        {"op": "replace", "path": "displayName", "value": 42},
    ]

    with pytest.raises(ValueError):
        apply_patch(target, patch, SCHEMA)

    assert target == original


def test_patch_batch_requests_are_independent():
    requests = [
        {
            "id": "alpha",
            "target": {"displayName": "Alpha", "userName": "alice"},
            "patch": [
                {"op": "replace", "path": "displayName", "value": "Alpha Two"}
            ],
        },
        {
            "id": "beta",
            "target": {"displayName": "Beta", "userName": "bob"},
            "patch": [
                {"op": "replace", "path": "displayName", "value": "Beta Two"}
            ],
        },
    ]

    results = patch_batch(requests, SCHEMA)

    assert results["alpha"]["ok"] is True
    assert results["alpha"]["target"]["displayName"] == "Alpha Two"
    assert results["alpha"]["target"]["userName"] == "alice"
    assert results["beta"]["ok"] is True
    assert results["beta"]["target"]["displayName"] == "Beta Two"
    assert results["beta"]["target"]["userName"] == "bob"