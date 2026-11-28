from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterator

from core.models import Node

try:
    import orjson
except ImportError:
    orjson = None

_KIND_BY_FILE = {
    "users": "User",
    "user": "User",
    "computers": "Computer",
    "computer": "Computer",
    "groups": "Group",
    "group": "Group",
    "domains": "Domain",
    "domain": "Domain",
    "gpos": "GPO",
    "ous": "OU",
}


def _read_json(path: Path) -> Any:
    raw = path.read_bytes()
    try:
        return orjson.loads(raw) if orjson else json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def _norm_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def _records(payload: Any) -> Iterator[dict[str, Any]]:
    if isinstance(payload, list):
        yield from (row for row in payload if isinstance(row, dict))
        return
    if not isinstance(payload, dict):
        return
    for key in ("data", "results", "items", "objects"):
        value = payload.get(key)
        if isinstance(value, list):
            yield from (row for row in value if isinstance(row, dict))
            return
    # LDAP/nxc dumps commonly wrap a result list under an arbitrary key.
    for value in payload.values():
        if isinstance(value, list) and value and all(isinstance(row, dict) for row in value):
            yield from value
            return
    yield payload


def _pick(properties: dict[str, Any], names: tuple[str, ...], default: Any = "") -> Any:
    normalized = {_norm_key(key): value for key, value in properties.items()}
    for name in names:
        value = normalized.get(_norm_key(name))
        if value not in (None, ""):
            return value
    return default


def _node(record: dict[str, Any], kind: str, source: str, index: int) -> Node:
    # BloodHound v4/CE stores most fields under Properties.
    properties = record.get("Properties")
    if not isinstance(properties, dict):
        properties = record.get("properties")
    if not isinstance(properties, dict):
        properties = record

    identifier = str(
        _pick(
            properties,
            ("ObjectIdentifier", "objectid", "ObjectSid", "sid", "distinguishedName", "dn", "id"),
            _pick(record, ("ObjectIdentifier", "objectid", "ObjectSid", "sid", "id"), f"{source}:{index}"),
        )
    )
    name_value = _pick(properties, ("name", "samaccountname", "displayname", "dn", "distinguishedName"))
    name = str(name_value or identifier)
    record_kind = _pick(properties, ("type", "objecttype", "objectclass"))
    if record_kind:
        kind = str(record_kind).split(",")[0].title()
    return Node(identifier=identifier, name=name, kind=kind, properties=properties, source=source)


def load_directory(path: Path) -> list[Node]:
    """Load BloodHound exports or individual JSON LDAP/nxc dumps from a path."""
    path = path.expanduser()
    if path.is_file():
        files = [path] if path.suffix.casefold() == ".json" else []
    elif path.is_dir():
        files = sorted(path.glob("*.json"))
    else:
        raise ValueError(f"Path does not exist: {path}")
    if not files:
        raise ValueError(f"No .json files found at {path}")

    nodes: list[Node] = []
    seen: set[tuple[str, str]] = set()
    for file in files:
        kind = _KIND_BY_FILE.get(file.stem.casefold(), "Unknown")
        payload = _read_json(file)
        for index, record in enumerate(_records(payload)):
            node = _node(record, kind, file.name, index)
            key = (node.identifier.casefold(), node.kind.casefold())
            if key not in seen:
                nodes.append(node)
                seen.add(key)
    return nodes
