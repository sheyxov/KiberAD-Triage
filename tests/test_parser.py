import json

from core.parser import load_directory


def test_loads_bloodhound_properties_and_resolves_identifier(tmp_path):
    (tmp_path / "users.json").write_text(json.dumps({
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1100",
                "Properties": {"name": "alice@example.test", "enabled": True, "hasspn": True},
            }
        ]
    }))

    nodes = load_directory(tmp_path)

    assert len(nodes) == 1
    assert nodes[0].identifier == "S-1-5-21-1-2-3-1100"
    assert nodes[0].name == "alice@example.test"
    assert nodes[0].kind == "User"


def test_loads_single_wrapped_ldap_json_file(tmp_path):
    path = tmp_path / "ldap.json"
    path.write_text(json.dumps({"entries": [{"dn": "CN=Alice,DC=example,DC=test", "sAMAccountName": "alice"}]}))

    nodes = load_directory(path)

    assert len(nodes) == 1
    assert nodes[0].name == "alice"
    assert nodes[0].kind == "Unknown"
