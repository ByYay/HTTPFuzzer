from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class FuzzStrategy(str, Enum):
    SNIPE = "Snipe"
    BATTLE_RAM = "Battle Ram"
    FORKSTRIKE = "Forkstrike"
    CLUSTER_BLAST = "Cluster Blast"


@dataclass(slots=True)
class ParsedRequest:
    method: str
    target: str
    http_version: str
    headers: list[tuple[str, str]]
    body: str
    url: str
    cookies: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class FuzzCase:
    sequence: int
    payload_label: str
    payloads: tuple[str, ...]
    raw_request: str


@dataclass(slots=True)
class FuzzConfig:
    workers: int = 5
    timeout_seconds: float = 10.0
    delay_seconds: float = 0.0
    follow_redirects: bool = False
    verify_tls: bool = True
    proxy: str = ""
    user_agent: str = "HTTPFuzzer/1.0 (authorized-security-testing)"
    retry_count: int = 0
    scheme_override: str | None = None
    url_encode_payloads: bool = False


@dataclass(slots=True)
class AnalysisRules:
    match_patterns: list[str] = field(default_factory=list)
    match_as_regex: bool = False
    case_sensitive: bool = False
    invert_match: bool = False
    extraction_patterns: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ResponseRecord:
    sequence: int
    payload_label: str
    request_raw: str
    status_code: int | None
    response_headers: list[tuple[str, str]]
    response_body: str
    response_raw: str
    length: int
    words: int
    lines: int
    elapsed_ms: float
    matches: list[str] = field(default_factory=list)
    extractions: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def match_summary(self) -> str:
        parts = list(self.matches)
        parts.extend(f"Extract: {value}" for value in self.extractions)
        return "; ".join(parts)
