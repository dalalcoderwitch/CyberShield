from pathlib import Path

from security_scanner.report import ENGINE_VERSION


def test_engine_version():
    assert ENGINE_VERSION == "1.1.0"


def test_policy_version_identifier():
    root = Path(__file__).resolve().parents[1]
    source = (root / "security_scanner/assessment.py").read_text(
        encoding="utf-8-sig"
    )
    assert '"policy_version": "cybershield-observation-v2"' in source
