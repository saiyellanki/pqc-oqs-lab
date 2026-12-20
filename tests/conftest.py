"""Shared fixtures that generate ephemeral classical certificates."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest


def _openssl(args: list[str]) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@pytest.fixture
def classical_dir(tmp_path: Path) -> Path:
    cert_dir = tmp_path / "classical"
    cert_dir.mkdir()
    _openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(cert_dir / "rsa2048.key"),
            "-out",
            str(cert_dir / "rsa2048.crt"),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=test-rsa-2048",
        ]
    )
    _openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ED25519",
            "-keyout",
            str(cert_dir / "ed25519.key"),
            "-out",
            str(cert_dir / "ed25519.crt"),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=test-ed25519",
        ]
    )
    return cert_dir


@pytest.fixture
def examples_dir() -> Path:
    return Path(__file__).resolve().parents[1] / "examples"
