"""Data models for multi-instance IDA proxy."""

from typing import NotRequired, TypedDict


class InstanceConfig(TypedDict, total=False):
    alias: str
    host: str
    port: int
    label: str


class InstanceStatus(TypedDict):
    alias: str
    host: str
    port: int
    label: str
    reachable: bool
    primary: bool


class MultiSessionState(TypedDict):
    aliases: dict[str, tuple[str, int, str]]  # alias -> (host, port, label)
    primary_alias: str | None
    active: bool


class SelectResult(TypedDict):
    success: bool
    instances: list[InstanceStatus]
    message: str
    error: NotRequired[str]


class MatchResult(TypedDict, total=False):
    query: str
    source_addr: str
    source_name: str | None
    target_addr: str | None
    signature: str | None
    match_count: int
    confidence: str  # "exact_signature" | "xref_signature" | "none"
    error: str


class PortResult(TypedDict, total=False):
    source_name: str
    source_addr: str
    target_addr: str | None
    ported: bool
    confidence: str
    error: str


class DiffResult(TypedDict):
    addr_a: str
    addr_b: str
    alias_a: str
    alias_b: str
    name_a: str | None
    name_b: str | None
    decomp_a: str | None
    decomp_b: str | None
    match_confidence: str


class NewOrChangedResult(TypedDict, total=False):
    target_addr: str
    target_name: str | None
    source_addr: str | None
    source_name: str | None
    status: str  # "new" | "changed" | "matched"
    signature_match: bool
    error: str
