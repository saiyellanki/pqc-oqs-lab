"""CLI, directory scan, and readiness report tests."""

from __future__ import annotations

import json
from pathlib import Path

from cbom_scanner.cli import main
from cbom_scanner.report import render_markdown
from cbom_scanner.risk import summarize
from cbom_scanner.scan import scan_path


def test_scan_examples_offline(examples_dir: Path, capsys) -> None:
    rc = main(["scan", str(examples_dir), "--offline", "--format", "cli"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "pqc-cbom readiness summary" in out
    assert "overall_hndl_risk=" in out


def test_scan_examples_json(examples_dir: Path, tmp_path: Path) -> None:
    output = tmp_path / "cbom.json"
    markdown = tmp_path / "summary.md"
    rc = main(
        [
            "scan",
            str(examples_dir),
            "--offline",
            "--format",
            "json",
            "-o",
            str(output),
            "--markdown-out",
            str(markdown),
        ]
    )
    assert rc == 0
    bom = json.loads(output.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    names = {component["name"] for component in bom["components"]}
    assert any(name.startswith("RSA-1024") or name == "RSA-1024" for name in names)
    assert "X25519MLKEM768" in names
    assert "ML-DSA-65" in names
    text = markdown.read_text(encoding="utf-8")
    assert "harvest-now" in text
    assert "10.5281/zenodo.24793498" in text


def test_scan_path_finds_legacy_and_hybrid(examples_dir: Path) -> None:
    findings = scan_path(examples_dir, offline=True)
    readiness = {item.classification.readiness for item in findings if item.classification}
    algorithms = {item.algorithm for item in findings}
    assert "retire-now" in readiness
    assert "hybrid-ready" in readiness or "X25519MLKEM768" in algorithms
    stats = summarize(findings)
    assert stats["retire_now"] >= 1
    report = render_markdown(findings)
    assert "Prioritized findings" in report


def test_classify_command(capsys) -> None:
    rc = main(["classify", "RSA", "--bits", "1024"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["readiness"] == "retire-now"


def test_offline_ignores_live(examples_dir: Path, capsys) -> None:
    rc = main(["scan", str(examples_dir), "--offline", "--live", "example.invalid:443"])
    assert rc == 0
    err = capsys.readouterr().err
    assert "offline" in err.lower()
