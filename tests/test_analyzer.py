from core.analyzer import analyze
from core.models import Node


def test_detects_exposure_indicators_without_creating_paths():
    user = Node("S-1", "svc@example.test", "User", {
        "enabled": True,
        "hasspn": True,
        "admincount": True,
        "dontreqpreauth": "true",
        "unconstraineddelegation": False,
    })

    report = analyze([user])

    assert {finding.category for finding in report.findings} == {"kerberoastable", "as-rep"}
    assert next(f for f in report.findings if f.category == "kerberoastable").severity == "CRITICAL"


def test_excludes_krbtgt_service_account_and_disabled_user():
    nodes = [
        Node("S-1", "krbtgt@example.test", "User", {"hasspn": True, "enabled": True}),
        Node("S-2", "disabled@example.test", "User", {"hasspn": True, "enabled": False}),
    ]

    assert analyze(nodes).findings == []
