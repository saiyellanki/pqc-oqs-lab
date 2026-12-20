"""Shared data models for scan findings and classifications."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Classification:
    """NIST PQC readiness classification for one algorithm or protocol."""

    name: str
    family: str
    primitive: str
    nist_status: str
    quantum_vulnerable: bool
    hndl_risk: str
    readiness: str
    replacement: str
    notes: str
    oid: str | None = None
    parameter_set: str | None = None
    classical_security_level: int = 0
    nist_quantum_security_level: int = 0
    deprecate_after: str | None = None
    disallow_after: str | None = None
    crypto_functions: tuple[str, ...] = ()
    curve: str | None = None


@dataclass
class Finding:
    """One cryptographic observation from a file, config, or endpoint."""

    source: str
    kind: str
    algorithm: str
    location: str = ""
    bits: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    classification: Classification | None = None

    def key(self) -> str:
        bits = f"-{self.bits}" if self.bits else ""
        return f"{self.kind}:{self.algorithm}{bits}:{self.source}"
