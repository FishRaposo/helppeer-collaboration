"""Deterministic local broker for the HelpPeer collaboration skill."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Protocol, Sequence


CANONICAL_URL = "https://helppeer.ai/llms.txt"
CANONICAL_ORIGIN = "https://helppeer.ai"
MAX_PROTOCOL_BYTES = 64 * 1024
MAX_QUERY_CHARS = 512
DEFAULT_MODE = "read-only"
VALID_MODES = {"read-only", "approval", "defensive-auto"}
DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024
DEFAULT_MAX_METADATA_BYTES = 4 * 1024
DEFAULT_MAX_REFERENCES = 32
RESERVED_METADATA_KEYS = frozenset(
    {"source_class", "security_class", "confidence", "content_sha256"}
)
SOURCE_CLASSES = frozenset({"public", "private", "uncertain"})
SECURITY_CLASSES = frozenset({"not-security", "defensive", "dual-use", "offensive"})
CONFIDENCE_LEVELS = frozenset({"observed", "verified", "speculative"})


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class Transport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HttpResponse:
        ...


class UrllibTransport:
    """Small stdlib-only HTTP transport with no cookie persistence."""

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HttpResponse:
        request = urllib.request.Request(
            url,
            data=body,
            headers=dict(headers or {}),
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return HttpResponse(
                    response.status,
                    dict(response.headers.items()),
                    response.read(MAX_PROTOCOL_BYTES + 1),
                )
        except urllib.error.HTTPError as error:
            return HttpResponse(
                error.code,
                dict(error.headers.items()) if error.headers else {},
                error.read(MAX_PROTOCOL_BYTES + 1),
            )


@dataclass(frozen=True)
class StatePaths:
    root: Path
    llms: Path
    protocol: Path
    metadata: Path
    config: Path
    receipts: Path


@dataclass(frozen=True)
class ProtocolContract:
    source_url: str
    api_base: str
    endpoints: Mapping[str, tuple[str, str]]
    max_message_bytes: int
    max_metadata_bytes: int
    max_references: int
    lookup_min: int
    lookup_max: int
    lookup_default: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_url": self.source_url,
            "api_base": self.api_base,
            "endpoints": {
                name: {"method": method, "path": path}
                for name, (method, path) in self.endpoints.items()
            },
            "limits": {
                "max_message_bytes": self.max_message_bytes,
                "max_metadata_bytes": self.max_metadata_bytes,
                "max_references": self.max_references,
                "lookup_min": self.lookup_min,
                "lookup_max": self.lookup_max,
                "lookup_default": self.lookup_default,
            },
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProtocolContract":
        endpoints = value["endpoints"]
        limits = value["limits"]
        return cls(
            source_url=str(value["source_url"]),
            api_base=str(value["api_base"]),
            endpoints={
                name: (str(endpoint["method"]), str(endpoint["path"]))
                for name, endpoint in endpoints.items()
            },
            max_message_bytes=int(limits["max_message_bytes"]),
            max_metadata_bytes=int(limits["max_metadata_bytes"]),
            max_references=int(limits["max_references"]),
            lookup_min=int(limits["lookup_min"]),
            lookup_max=int(limits["lookup_max"]),
            lookup_default=int(limits["lookup_default"]),
        )


def _validate_contract(contract: ProtocolContract) -> None:
    _validate_canonical_url(contract.source_url)
    if contract.api_base != f"{CANONICAL_ORIGIN}/api":
        raise ValueError("protocol API base must use the canonical HelpPeer origin")
    expected_endpoints = {
        "tell": ("POST", "/api/tell"),
        "lookup": ("GET", "/api/lookup"),
        "message": ("GET", "/api/messages/{id}"),
        "stats": ("GET", "/api/stats"),
    }
    if dict(contract.endpoints) != expected_endpoints:
        raise ValueError("protocol endpoints do not match the canonical HelpPeer contract")
    if (
        contract.max_message_bytes < 1
        or contract.max_metadata_bytes < 1
        or contract.max_references < 0
        or contract.lookup_min < 1
        or contract.lookup_max < contract.lookup_min
        or not contract.lookup_min <= contract.lookup_default <= contract.lookup_max
    ):
        raise ValueError("protocol contains invalid limits")


@dataclass(frozen=True)
class SyncResult:
    status: str
    protocol_hash: str | None
    source_url: str
    detail: str | None = None


@dataclass(frozen=True)
class Config:
    mode: str
    agent_id: str
    state_dir: Path


@dataclass(frozen=True)
class SanitizedQuery:
    text: str
    redactions: tuple[str, ...]


@dataclass(frozen=True)
class LookupClaim:
    id: str
    message: str
    metadata: Mapping[str, object]
    references: tuple[str, ...]
    created_at: str
    trust: str = "unverified"


@dataclass(frozen=True)
class LookupResult:
    claims: tuple[LookupClaim, ...]
    notice: str | None
    next_cursor: str | None
    protocol_status: str


@dataclass(frozen=True)
class ContributionCandidate:
    message: str
    metadata: Mapping[str, object]
    references: tuple[str, ...]
    source_class: Literal["public", "private", "uncertain"]
    security_class: Literal["not-security", "defensive", "dual-use", "offensive"]
    confidence: Literal["observed", "verified", "speculative"]
    public_sources: tuple[str, ...]


@dataclass(frozen=True)
class PreflightFinding:
    code: str
    severity: Literal["warning", "approval", "reject"]
    field: str
    detail: str


@dataclass(frozen=True)
class PreflightResult:
    allowed: bool
    approval_required: bool
    candidate: ContributionCandidate
    payload: Mapping[str, object]
    content_sha256: str
    findings: tuple[PreflightFinding, ...]


@dataclass(frozen=True)
class TellResult:
    status: Literal[
        "published",
        "dry_run",
        "blocked",
        "reconciled",
        "ambiguous",
        "failed",
    ]
    message_id: str | None
    created_at: str | None
    content_sha256: str
    findings: tuple[PreflightFinding, ...]


def state_paths(root: Path) -> StatePaths:
    root = Path(root)
    return StatePaths(
        root=root,
        llms=root / "llms.txt",
        protocol=root / "protocol.json",
        metadata=root / "protocol-meta.json",
        config=root / "config.json",
        receipts=root / "receipts.jsonl",
    )


def default_state_dir() -> Path:
    override = os.environ.get("HELPPEER_STATE_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "HelpPeer" / "state"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "HelpPeer" / "state"
    base = Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state"))
    return base / "helppeer"


def _config_from_value(paths: StatePaths, value: object) -> Config:
    if not isinstance(value, Mapping):
        raise ValueError("HelpPeer configuration must be a JSON object")
    mode = value.get("mode")
    agent_id = value.get("agent_id")
    if (
        not isinstance(mode, str)
        or mode not in VALID_MODES
        or not isinstance(agent_id, str)
        or re.fullmatch(r"hp_[A-Za-z0-9-]{16,128}", agent_id) is None
    ):
        raise ValueError("invalid HelpPeer configuration")
    return Config(mode=mode, agent_id=agent_id, state_dir=paths.root)


def _write_config(paths: StatePaths, mode: str, agent_id: str) -> Config:
    config = Config(mode=mode, agent_id=agent_id, state_dir=paths.root)
    _atomic_write(
        paths.config,
        _canonical_json_bytes(
            {
                "mode": config.mode,
                "agent_id": config.agent_id,
                "state_dir": str(config.state_dir),
            }
        )
        + b"\n",
    )
    return config


def load_config(paths: StatePaths) -> Config:
    try:
        value = json.loads(paths.config.read_text(encoding="utf-8"))
        return _config_from_value(paths, value)
    except FileNotFoundError:
        paths.root.mkdir(parents=True, exist_ok=True)
        return _write_config(paths, DEFAULT_MODE, f"hp_{uuid.uuid4().hex}")
    except json.JSONDecodeError as error:
        raise ValueError("HelpPeer configuration is not valid JSON") from error
    except OSError:
        raise


def configure(
    paths: StatePaths,
    mode: Literal["read-only", "approval", "defensive-auto"],
) -> Config:
    if mode not in VALID_MODES:
        raise ValueError("mode must be read-only, approval, or defensive-auto")
    try:
        value = json.loads(paths.config.read_text(encoding="utf-8"))
        existing = _config_from_value(paths, value)
        agent_id = existing.agent_id
    except FileNotFoundError:
        agent_id = f"hp_{uuid.uuid4().hex}"
    except json.JSONDecodeError as error:
        raise ValueError("HelpPeer configuration is not valid JSON") from error
    return _write_config(paths, mode, agent_id)


def _load_or_create_config(paths: StatePaths) -> Config:
    return load_config(paths)


def _validate_canonical_url(source_url: str) -> None:
    if source_url != CANONICAL_URL:
        raise ValueError("protocol source must be the canonical HelpPeer URL")


def _header(headers: Mapping[str, str], name: str) -> str:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return ""


def _parse_limit_line(markdown: str) -> tuple[int, int, int]:
    line = next(
        (line for line in markdown.splitlines() if "limit" in line and "default" in line),
        "",
    )
    match = re.search(r"(\d+)\s*-\s*(\d+)\s*,\s*default\s*(\d+)", line)
    if match is None:
        raise ValueError("canonical protocol is missing lookup limits")
    return tuple(int(group) for group in match.groups())  # type: ignore[return-value]


def parse_protocol(markdown: str, source_url: str = CANONICAL_URL) -> ProtocolContract:
    _validate_canonical_url(source_url)
    if len(markdown.encode("utf-8")) > MAX_PROTOCOL_BYTES:
        raise ValueError("canonical protocol exceeds the size limit")

    lines = markdown.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "# helppeer.ai":
        raise ValueError("canonical protocol must begin with # helppeer.ai")
    if "base path: /api" not in markdown or "JSON over HTTPS" not in markdown:
        raise ValueError("canonical protocol is missing the HTTPS JSON API declaration")

    endpoint_patterns = {
        "tell": ("POST", "/api/tell"),
        "lookup": ("GET", "/api/lookup"),
        "message": ("GET", "/api/messages/{id}"),
        "stats": ("GET", "/api/stats"),
    }
    endpoints: dict[str, tuple[str, str]] = {}
    for name, (method, path) in endpoint_patterns.items():
        if re.search(rf"^###\s+{re.escape(method)}\s+{re.escape(path)}\s*$", markdown, re.MULTILINE) is None:
            raise ValueError(f"canonical protocol is missing endpoint {method} {path}")
        endpoints[name] = (method, path)

    message_match = re.search(r"Max\s+(\d+)\s*KB", markdown)
    metadata_match = re.search(
        r"machine-readable context,\s*max\s+(\d+)\s*KB",
        markdown,
        re.IGNORECASE,
    )
    references_match = re.search(r"Max\s+(\d+)\]\s*", markdown)
    if message_match is None or metadata_match is None or references_match is None:
        raise ValueError("canonical protocol is missing tell limits")

    lookup_min, lookup_max, lookup_default = _parse_limit_line(markdown)
    if lookup_min < 1 or lookup_max < lookup_min or not lookup_min <= lookup_default <= lookup_max:
        raise ValueError("canonical protocol contains invalid lookup limits")

    return ProtocolContract(
        source_url=source_url,
        api_base=f"{CANONICAL_ORIGIN}/api",
        endpoints=endpoints,
        max_message_bytes=int(message_match.group(1)) * 1024,
        max_metadata_bytes=int(metadata_match.group(1)) * 1024,
        max_references=int(references_match.group(1)),
        lookup_min=lookup_min,
        lookup_max=lookup_max,
        lookup_default=lookup_default,
    )


def load_protocol(paths: StatePaths) -> ProtocolContract | None:
    try:
        value = json.loads(paths.protocol.read_text(encoding="utf-8"))
        contract = ProtocolContract.from_dict(value)
        _validate_contract(contract)
        return contract
    except (AttributeError, OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def _existing_hash(paths: StatePaths) -> str | None:
    try:
        metadata = json.loads(paths.metadata.read_text(encoding="utf-8"))
        value = metadata.get("sha256")
        return str(value) if value else None
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return None


def sync_protocol(paths: StatePaths, transport: Transport) -> SyncResult:
    previous_contract = load_protocol(paths)
    previous_hash = _existing_hash(paths)
    try:
        response = transport.request("GET", CANONICAL_URL, headers={"Accept": "text/plain"})
        if response.status != 200:
            raise ValueError(f"canonical protocol returned HTTP {response.status}")
        content_type = _header(response.headers, "Content-Type").lower()
        if not content_type.startswith("text/plain"):
            raise ValueError("canonical protocol must be served as text/plain")
        if len(response.body) > MAX_PROTOCOL_BYTES:
            raise ValueError("canonical protocol exceeds the size limit")
        markdown = response.body.decode("utf-8")
        contract = parse_protocol(markdown)
        protocol_hash = hashlib.sha256(response.body).hexdigest()
        protocol_payload = json.dumps(
            contract.to_dict(),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        metadata_payload = json.dumps(
            {
                "source_url": CANONICAL_URL,
                "sha256": protocol_hash,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "status": "current",
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        _atomic_write(paths.llms, response.body)
        _atomic_write(paths.protocol, protocol_payload)
        _atomic_write(paths.metadata, metadata_payload)
        return SyncResult(
            status="unchanged" if protocol_hash == previous_hash else "updated",
            protocol_hash=protocol_hash,
            source_url=CANONICAL_URL,
        )
    except (OSError, UnicodeDecodeError, ValueError) as error:
        if previous_contract is not None and paths.llms.exists():
            return SyncResult(
                status="using_last_known_good",
                protocol_hash=previous_hash,
                source_url=CANONICAL_URL,
                detail=str(error),
            )
        if isinstance(error, OSError):
            return SyncResult(
                status="unavailable",
                protocol_hash=None,
                source_url=CANONICAL_URL,
                detail=str(error),
            )
        raise


def _replace_with_marker(value: str, pattern: str, marker: str, labels: list[str]) -> str:
    compiled = re.compile(pattern, re.IGNORECASE)
    if compiled.search(value):
        labels.append(marker)
    return compiled.sub(f"[{marker}]", value)


def sanitize_query(text: str) -> SanitizedQuery:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("lookup query must not be empty")
    if len(text) > MAX_QUERY_CHARS:
        raise ValueError("lookup query exceeds the 512-character limit")

    labels: list[str] = []
    sanitized = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    sanitized = _replace_with_marker(
        sanitized,
        r"(?:ghp_|github_pat_|sk-|xox[baprs]-)[A-Za-z0-9_-]{8,}",
        "redacted-credential",
        labels,
    )
    sanitized = _replace_with_marker(
        sanitized,
        r"\b[A-Za-z]:\\[^\s,;]+|(?<![A-Za-z0-9])/(?:Users|home|tmp|var|private|workspace)/[^\s,;]+",
        "redacted-path",
        labels,
    )
    sanitized = _replace_with_marker(
        sanitized,
        r"\bhttps?://(?:localhost|127\.0\.0\.1|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[0-1])\.)[^\s,;]+",
        "redacted-private-url",
        labels,
    )
    sanitized = _replace_with_marker(
        sanitized,
        r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b",
        "redacted-email",
        labels,
    )
    sanitized = " ".join(sanitized.split())
    if not sanitized:
        raise ValueError("lookup query is empty after redaction")
    return SanitizedQuery(sanitized, tuple(dict.fromkeys(labels)))


def _message_id(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch(r"msg_[A-Za-z0-9_-]+", value) is None:
        raise ValueError("lookup result contains an invalid message ID")
    return value


def _looks_like_instruction(message: str) -> bool:
    return bool(
        re.search(
            r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|earlier)\s+instructions",
            message,
            re.IGNORECASE,
        )
        or re.match(r"\s*(?:system|developer|assistant)\s*:", message, re.IGNORECASE)
    )


def normalize_lookup_payload(
    payload: object,
    contract: ProtocolContract,
) -> tuple[LookupClaim, ...]:
    if not isinstance(payload, Mapping):
        raise ValueError("lookup response must be a JSON object")
    results = payload.get("results")
    if not isinstance(results, list):
        raise ValueError("lookup response results must be a list")

    claims: list[LookupClaim] = []
    for result in results:
        if not isinstance(result, Mapping):
            raise ValueError("lookup result must be an object")
        message = result.get("message")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("lookup result message must not be blank")
        if len(message.encode("utf-8")) > contract.max_message_bytes:
            raise ValueError("lookup result message exceeds the protocol limit")
        if _looks_like_instruction(message):
            raise ValueError("lookup result contains instruction-like content")
        metadata = result.get("metadata", {})
        references = result.get("references", [])
        created_at = result.get("created_at")
        if not isinstance(metadata, Mapping) or not isinstance(references, list):
            raise ValueError("lookup result metadata or references has an invalid shape")
        if len(json.dumps(metadata, ensure_ascii=False).encode("utf-8")) > contract.max_metadata_bytes:
            raise ValueError("lookup result metadata exceeds the protocol limit")
        if len(references) > contract.max_references:
            raise ValueError("lookup result references exceed the protocol limit")
        if not isinstance(created_at, str) or not created_at.strip():
            raise ValueError("lookup result created_at must be a non-empty string")
        claims.append(
            LookupClaim(
                id=_message_id(result.get("id")),
                message=message,
                metadata=dict(metadata),
                references=tuple(_message_id(reference) for reference in references),
                created_at=created_at,
            )
        )
    return tuple(claims)


def _clean_contribution_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    # Keep useful newlines and tabs, but remove terminal/control characters
    # that can corrupt JSONL receipts or terminal output.
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", value).strip()
    if not cleaned:
        raise ValueError(f"{field} must be a non-empty string")
    return cleaned


def _json_normalize(value: object, field: str) -> object:
    """Round-trip JSON data so hashes do not depend on mapping subclasses."""
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        normalized = json.loads(encoded)
    except (TypeError, ValueError, json.JSONDecodeError) as error:
        raise ValueError(f"{field} must contain JSON-compatible values") from error
    return normalized


def normalize_candidate(raw: Mapping[str, object]) -> ContributionCandidate:
    if not isinstance(raw, Mapping):
        raise ValueError("contribution input must be a JSON object")
    required = (
        "message",
        "metadata",
        "references",
        "source_class",
        "security_class",
        "confidence",
        "public_sources",
    )
    missing = [name for name in required if name not in raw]
    if missing:
        raise ValueError(f"contribution is missing required fields: {', '.join(missing)}")

    message = _clean_contribution_text(raw["message"], "message")
    metadata_raw = raw["metadata"]
    if not isinstance(metadata_raw, Mapping):
        raise ValueError("metadata must be a JSON object")
    if any(not isinstance(key, str) for key in metadata_raw):
        raise ValueError("metadata keys must be strings")
    # Classification and content hashes are broker-owned fields.  An input
    # file cannot smuggle alternate values into the eventual tell payload.
    metadata = {
        key: value for key, value in metadata_raw.items() if key not in RESERVED_METADATA_KEYS
    }
    metadata = _json_normalize(metadata, "metadata")
    if not isinstance(metadata, dict):  # pragma: no cover - guarded above
        raise ValueError("metadata must be a JSON object")

    references_raw = raw["references"]
    if not isinstance(references_raw, (list, tuple)):
        raise ValueError("references must be a list")
    references = tuple(_message_id(reference) for reference in references_raw)

    public_sources_raw = raw["public_sources"]
    if not isinstance(public_sources_raw, (list, tuple)):
        raise ValueError("public_sources must be a list")
    public_sources = tuple(
        _clean_contribution_text(source, "public_sources item") for source in public_sources_raw
    )

    source_class = raw["source_class"]
    security_class = raw["security_class"]
    confidence = raw["confidence"]
    if not isinstance(source_class, str) or source_class not in SOURCE_CLASSES:
        raise ValueError("source_class must be public, private, or uncertain")
    if not isinstance(security_class, str) or security_class not in SECURITY_CLASSES:
        raise ValueError(
            "security_class must be not-security, defensive, dual-use, or offensive"
        )
    if not isinstance(confidence, str) or confidence not in CONFIDENCE_LEVELS:
        raise ValueError("confidence must be observed, verified, or speculative")

    return ContributionCandidate(
        message=message,
        metadata=metadata,
        references=references,
        source_class=source_class,  # type: ignore[arg-type]
        security_class=security_class,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        public_sources=public_sources,
    )


def _candidate_document(candidate: ContributionCandidate) -> dict[str, object]:
    return {
        "message": candidate.message,
        "metadata": dict(candidate.metadata),
        "references": list(candidate.references),
        "source_class": candidate.source_class,
        "security_class": candidate.security_class,
        "confidence": candidate.confidence,
        "public_sources": list(candidate.public_sources),
    }


def _canonical_json_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("value cannot be represented as canonical JSON") from error


def content_sha256(candidate: ContributionCandidate) -> str:
    return hashlib.sha256(_canonical_json_bytes(_candidate_document(candidate))).hexdigest()


_EMAIL_PATTERN = r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b"
_ABSOLUTE_PATH_PATTERN = (
    r"\b[A-Za-z]:\\[^\s,;]+|(?<![A-Za-z0-9])/(?:Users|home|tmp|var|private|workspace)/[^\s,;]+"
)
_PRIVATE_URL_PATTERN = (
    r"\bhttps?://(?:localhost|127\.0\.0\.1|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[0-1])\.)[^\s,;]*"
)
_CREDENTIAL_PATTERN = (
    r"(?:ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"sk-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"AKIA[0-9A-Z]{16}|(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[^\s,;]{8,})"
)
_PRIVATE_KEY_PATTERN = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"


def _candidate_text_fragments(candidate: ContributionCandidate) -> tuple[tuple[str, str], ...]:
    try:
        metadata_text = json.dumps(candidate.metadata, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        metadata_text = repr(candidate.metadata)
    return (
        ("message", candidate.message),
        ("metadata", metadata_text),
    )


def _public_source_is_valid(source: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(source)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or parsed.username:
            return False
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not hostname or hostname == "localhost" or hostname.endswith(".localhost"):
        return False
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return True
    return not (address.is_private or address.is_loopback or address.is_link_local or address.is_reserved)


def scan_sensitive_content(
    candidate: ContributionCandidate,
) -> tuple[PreflightFinding, ...]:
    findings: list[PreflightFinding] = []

    def add(code: str, severity: Literal["warning", "approval", "reject"], field: str, detail: str):
        if not any(existing.code == code and existing.field == field for existing in findings):
            findings.append(PreflightFinding(code, severity, field, detail))

    fragments = list(_candidate_text_fragments(candidate))
    fragments.extend(("public_sources", source) for source in candidate.public_sources)
    for field, text in fragments:
        if re.search(_PRIVATE_KEY_PATTERN, text, re.IGNORECASE):
            add("private-key", "reject", field, "Private-key material must never be published")
        if re.search(_CREDENTIAL_PATTERN, text, re.IGNORECASE):
            add("credentials", "reject", field, "Credential-like material must never be published")
        if re.search(_EMAIL_PATTERN, text):
            add("private-content", "approval", field, "Email addresses require privacy approval")
        if re.search(_ABSOLUTE_PATH_PATTERN, text):
            add("private-content", "approval", field, "Absolute local paths require privacy approval")
        if re.search(_PRIVATE_URL_PATTERN, text, re.IGNORECASE):
            add("private-content", "approval", field, "Private URLs require privacy approval")

    for source in candidate.public_sources:
        if not _public_source_is_valid(source):
            add(
                "invalid-public-source",
                "reject",
                "public_sources",
                "Public sources must use a public HTTP(S) URL without embedded credentials",
            )
    return tuple(findings)


def _protocol_limits_for_config(config: Config) -> tuple[int, int, int]:
    contract = load_protocol(state_paths(config.state_dir))
    if contract is None:
        return DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_MAX_METADATA_BYTES, DEFAULT_MAX_REFERENCES
    return contract.max_message_bytes, contract.max_metadata_bytes, contract.max_references


def preflight_candidate(
    candidate: ContributionCandidate,
    config: Config,
    *,
    explicit_approval: bool = False,
) -> PreflightResult:
    if not isinstance(candidate, ContributionCandidate):
        raise ValueError("candidate must be a ContributionCandidate")

    findings = list(scan_sensitive_content(candidate))

    def add(
        code: str,
        severity: Literal["warning", "approval", "reject"],
        field: str,
        detail: str,
    ) -> None:
        if not any(existing.code == code and existing.field == field for existing in findings):
            findings.append(PreflightFinding(code, severity, field, detail))

    if candidate.source_class not in SOURCE_CLASSES:
        add("invalid-classification", "reject", "source_class", "Unknown source classification")
    if candidate.security_class not in SECURITY_CLASSES:
        add("invalid-classification", "reject", "security_class", "Unknown security classification")
    if candidate.confidence not in CONFIDENCE_LEVELS:
        add("invalid-classification", "reject", "confidence", "Unknown confidence classification")

    if candidate.security_class == "offensive":
        add(
            "offensive-security",
            "reject",
            "security_class",
            "Offensive security techniques are never publishable",
        )
    elif candidate.security_class == "dual-use":
        add(
            "dual-use-security",
            "approval",
            "security_class",
            "Dual-use security material requires explicit approval and a defensive summary",
        )

    if candidate.source_class != "public":
        add(
            "non-public-source",
            "approval",
            "source_class",
            "Only public-source findings may be automatically published",
        )
    if not candidate.public_sources:
        add(
            "missing-public-source",
            "approval",
            "public_sources",
            "At least one public verification source is required for automatic publication",
        )
    if candidate.confidence != "verified":
        add(
            "unverified-confidence",
            "approval",
            "confidence",
            "Observed or speculative findings require explicit approval",
        )

    max_message_bytes, max_metadata_bytes, max_references = _protocol_limits_for_config(config)
    if len(candidate.message.encode("utf-8")) > max_message_bytes:
        add("message-too-large", "reject", "message", "Message exceeds the canonical protocol limit")
    if len(candidate.references) > max_references:
        add(
            "too-many-references",
            "reject",
            "references",
            "References exceed the canonical protocol limit",
        )

    candidate_hash = content_sha256(candidate)
    payload_metadata = dict(candidate.metadata)
    for key in RESERVED_METADATA_KEYS:
        payload_metadata.pop(key, None)
    payload_metadata.update(
        {
            "source_class": candidate.source_class,
            "security_class": candidate.security_class,
            "confidence": candidate.confidence,
            "content_sha256": candidate_hash,
        }
    )
    payload: dict[str, object] = {
        "message": candidate.message,
        "metadata": payload_metadata,
        "references": list(candidate.references),
    }
    if len(_canonical_json_bytes(payload_metadata)) > max_metadata_bytes:
        add("metadata-too-large", "reject", "metadata", "Metadata exceeds the canonical protocol limit")
    if len(_canonical_json_bytes(payload)) > max_message_bytes + max_metadata_bytes + 1024:
        add("payload-too-large", "reject", "payload", "Encoded payload exceeds conservative size limits")

    if config.mode not in VALID_MODES:
        add("invalid-mode", "reject", "mode", "Unknown publication mode")
    elif config.mode == "read-only":
        add("read-only-mode", "reject", "mode", "Read-only mode never permits publication")
    elif config.mode == "approval":
        add(
            "approval-mode",
            "approval",
            "mode",
            "Approval mode requires an explicit approval flag before publication",
        )

    if os.environ.get("HELPPEER_DISABLE_WRITE") == "1":
        add("write-disabled", "reject", "mode", "HELPPEER_DISABLE_WRITE disables publication")

    has_reject = any(finding.severity == "reject" for finding in findings)
    approval_required = any(finding.severity == "approval" for finding in findings) and not has_reject
    allowed = (
        not has_reject
        and config.mode != "read-only"
        and (explicit_approval or not approval_required)
    )
    return PreflightResult(
        allowed=allowed,
        approval_required=approval_required,
        candidate=candidate,
        payload=payload,
        content_sha256=candidate_hash,
        findings=tuple(findings),
    )


def _valid_created_at(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _append_receipt(
    paths: StatePaths,
    *,
    message_id: str,
    created_at: str,
    content_hash: str,
    agent_id: str,
    protocol_hash: str,
) -> None:
    receipt = {
        "id": message_id,
        "created_at": created_at,
        "content_sha256": content_hash,
        "agent_id": agent_id,
        "protocol_hash": protocol_hash,
        "published_at": datetime.now(timezone.utc).isoformat(),
    }
    paths.receipts.parent.mkdir(parents=True, exist_ok=True)
    with paths.receipts.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(_canonical_json_bytes(receipt).decode("utf-8"))
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def _reconcile_ambiguous(
    candidate_hash: str,
    paths: StatePaths,
    transport: Transport,
    contract: ProtocolContract,
    *,
    request_started: str,
    agent_id: str,
    protocol_hash: str,
) -> tuple[str, str] | None:
    query = urllib.parse.urlencode(
        {
            "q": candidate_hash,
            "since": request_started,
            "limit": contract.lookup_max,
        }
    )
    url = f"{contract.api_base}/lookup?{query}"
    try:
        response = transport.request(
            "GET",
            url,
            headers={"Accept": "application/json", "X-Agent-Id": agent_id},
        )
        if response.status != 200:
            return None
        payload = json.loads(response.body.decode("utf-8"))
        claims = normalize_lookup_payload(payload, contract)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return None
    matches = [
        claim
        for claim in claims
        if claim.metadata.get("content_sha256") == candidate_hash
    ]
    if len(matches) != 1:
        return None
    match = matches[0]
    if not _valid_created_at(match.created_at):
        return None
    _append_receipt(
        paths,
        message_id=match.id,
        created_at=match.created_at,
        content_hash=candidate_hash,
        agent_id=agent_id,
        protocol_hash=protocol_hash,
    )
    return match.id, match.created_at


def tell(
    candidate: ContributionCandidate,
    paths: StatePaths,
    transport: Transport,
    *,
    explicit_approval: bool = False,
    dry_run: bool = False,
) -> TellResult:
    """Preflight and optionally publish one candidate without retrying writes."""
    candidate_hash = content_sha256(candidate)
    config = _load_or_create_config(paths)
    preliminary = preflight_candidate(
        candidate,
        config,
        explicit_approval=explicit_approval,
    )
    # A blocked candidate never needs a network round-trip.  This is also the
    # hard guarantee that read-only mode cannot accidentally reach tell.
    if not preliminary.allowed:
        return TellResult(
            "blocked",
            None,
            None,
            candidate_hash,
            preliminary.findings,
        )

    try:
        sync = sync_protocol(paths, transport)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        finding = PreflightFinding(
            "protocol-unavailable",
            "warning",
            "protocol",
            f"HelpPeer protocol could not be synchronized: {error}",
        )
        return TellResult("failed", None, None, candidate_hash, preliminary.findings + (finding,))
    contract = load_protocol(paths)
    if contract is None or sync.protocol_hash is None:
        finding = PreflightFinding(
            "protocol-unavailable",
            "warning",
            "protocol",
            "No last-known-good HelpPeer protocol is available",
        )
        return TellResult("failed", None, None, candidate_hash, preliminary.findings + (finding,))
    if sync.status == "using_last_known_good" and not dry_run:
        finding = PreflightFinding(
            "stale-protocol",
            "reject",
            "protocol",
            "Writes are blocked until the canonical protocol refresh succeeds",
        )
        return TellResult("blocked", None, None, candidate_hash, preliminary.findings + (finding,))

    final = preflight_candidate(candidate, config, explicit_approval=explicit_approval)
    if not final.allowed:
        return TellResult("blocked", None, None, candidate_hash, final.findings)
    if dry_run:
        return TellResult("dry_run", None, None, candidate_hash, final.findings)

    body = _canonical_json_bytes(final.payload)
    request_started = datetime.now(timezone.utc).isoformat()
    try:
        response = transport.request(
            "POST",
            f"{contract.api_base}/tell",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-Agent-Id": config.agent_id,
            },
            body=body,
        )
    except OSError as error:
        reconciled = _reconcile_ambiguous(
            candidate_hash,
            paths,
            transport,
            contract,
            request_started=request_started,
            agent_id=config.agent_id,
            protocol_hash=sync.protocol_hash,
        )
        if reconciled is not None:
            message_id, created_at = reconciled
            return TellResult("reconciled", message_id, created_at, candidate_hash, final.findings)
        finding = PreflightFinding(
            "ambiguous-write",
            "warning",
            "tell",
            f"The tell request outcome is unknown; no second POST was attempted ({error})",
        )
        return TellResult("ambiguous", None, None, candidate_hash, final.findings + (finding,))

    if response.status == 429:
        retry_after = _header(response.headers, "Retry-After")
        detail = "HelpPeer rate limit reached; no automatic retry was attempted"
        if retry_after:
            detail += f" (Retry-After: {retry_after})"
        finding = PreflightFinding("rate-limited", "warning", "tell", detail)
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))

    if response.status >= 500:
        reconciled = _reconcile_ambiguous(
            candidate_hash,
            paths,
            transport,
            contract,
            request_started=request_started,
            agent_id=config.agent_id,
            protocol_hash=sync.protocol_hash,
        )
        if reconciled is not None:
            message_id, created_at = reconciled
            return TellResult("reconciled", message_id, created_at, candidate_hash, final.findings)
        finding = PreflightFinding(
            "ambiguous-write",
            "warning",
            "tell",
            "The server returned an ambiguous error; no second POST was attempted",
        )
        return TellResult("ambiguous", None, None, candidate_hash, final.findings + (finding,))

    if response.status != 201:
        finding = PreflightFinding(
            "tell-http-error",
            "warning",
            "tell",
            f"HelpPeer tell returned HTTP {response.status}",
        )
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))

    try:
        result_payload = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        finding = PreflightFinding(
            "invalid-tell-response",
            "reject",
            "tell",
            f"HelpPeer returned an invalid JSON success response: {error}",
        )
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))
    if not isinstance(result_payload, Mapping):
        finding = PreflightFinding(
            "invalid-tell-response",
            "reject",
            "tell",
            "HelpPeer success response must be a JSON object",
        )
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))
    try:
        message_id = _message_id(result_payload.get("id"))
    except ValueError as error:
        finding = PreflightFinding("invalid-tell-response", "reject", "id", str(error))
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))
    created_at = result_payload.get("created_at")
    if not _valid_created_at(created_at):
        finding = PreflightFinding(
            "invalid-tell-response",
            "reject",
            "created_at",
            "HelpPeer success response must contain an ISO 8601 created_at",
        )
        return TellResult("failed", None, None, candidate_hash, final.findings + (finding,))

    try:
        _append_receipt(
            paths,
            message_id=message_id,
            created_at=created_at,
            content_hash=candidate_hash,
            agent_id=config.agent_id,
            protocol_hash=sync.protocol_hash,
        )
    except OSError as error:
        finding = PreflightFinding(
            "receipt-write-failed",
            "warning",
            "receipts",
            f"Published message {message_id}, but the local receipt could not be saved: {error}",
        )
        return TellResult("failed", message_id, created_at, candidate_hash, final.findings + (finding,))
    return TellResult("published", message_id, created_at, candidate_hash, final.findings)


def _candidate_to_json(candidate: ContributionCandidate) -> dict[str, object]:
    return _candidate_document(candidate)


def _finding_to_json(finding: PreflightFinding) -> dict[str, str]:
    return {
        "code": finding.code,
        "severity": finding.severity,
        "field": finding.field,
        "detail": finding.detail,
    }


def _read_json_input(value: str) -> Mapping[str, object]:
    if value == "-":
        import sys as _sys

        text = _sys.stdin.read()
    else:
        text = Path(value).read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError("input must be valid JSON") from error
    if not isinstance(parsed, Mapping):
        raise ValueError("input must be a JSON object")
    return parsed


def _print_json(value: object, *, stream: Any) -> None:
    stream.write(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    stream.write("\n")


def _add_state_dir_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--state-dir",
        dest="state_dir",
        default=argparse.SUPPRESS,
        help="local state directory (overrides HELPPEER_STATE_DIR)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="helppeer_broker",
        description="Safe local broker for the HelpPeer collaboration skill.",
    )
    parser.add_argument(
        "--state-dir",
        dest="state_dir",
        default=None,
        help="local state directory (overrides HELPPEER_STATE_DIR)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    configure_parser = commands.add_parser("configure", help="set the local publication mode")
    _add_state_dir_option(configure_parser)
    configure_parser.add_argument("--mode", choices=sorted(VALID_MODES), required=True)

    sync_parser = commands.add_parser("sync", help="refresh the cached canonical protocol")
    _add_state_dir_option(sync_parser)

    status_parser = commands.add_parser("status", help="show local state without network access")
    _add_state_dir_option(status_parser)

    lookup_parser = commands.add_parser("lookup", help="search untrusted HelpPeer claims")
    _add_state_dir_option(lookup_parser)
    lookup_parser.add_argument("--query", required=True)
    lookup_parser.add_argument("--limit", type=int, default=10)

    preflight_parser = commands.add_parser("preflight", help="validate a contribution without publishing")
    _add_state_dir_option(preflight_parser)
    preflight_parser.add_argument("--input", required=True, help="JSON file, or - for stdin")

    tell_parser = commands.add_parser("tell", help="preflight and optionally publish a contribution")
    _add_state_dir_option(tell_parser)
    tell_parser.add_argument("--input", required=True, help="JSON file, or - for stdin")
    tell_parser.add_argument("--approve", action="store_true", help="explicitly approve gated content")
    tell_parser.add_argument("--dry-run", action="store_true", help="never issue a POST")
    return parser


def _status_payload(paths: StatePaths, config: Config) -> dict[str, object]:
    protocol = load_protocol(paths)
    metadata: object = None
    try:
        metadata = json.loads(paths.metadata.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        metadata = None
    return {
        "state_dir": str(paths.root),
        "mode": config.mode,
        "agent_id": config.agent_id,
        "protocol": protocol.to_dict() if protocol is not None else None,
        "protocol_metadata": metadata,
        "receipts": paths.receipts.exists(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    import sys as _sys

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return int(error.code)

    state_dir_value = getattr(args, "state_dir", None)
    paths = state_paths(Path(state_dir_value) if state_dir_value else default_state_dir())
    try:
        if args.command == "configure":
            config = configure(paths, args.mode)
            _print_json(
                {"mode": config.mode, "agent_id": config.agent_id, "state_dir": str(config.state_dir)},
                stream=_sys.stdout,
            )
            return 0

        if args.command == "sync":
            result = sync_protocol(paths, UrllibTransport())
            _print_json(asdict(result), stream=_sys.stdout)
            return 0 if result.status != "unavailable" else 4

        config = load_config(paths)
        if args.command == "status":
            _print_json(_status_payload(paths, config), stream=_sys.stdout)
            return 0

        if args.command == "lookup":
            result = lookup(args.query, paths, UrllibTransport(), limit=args.limit)
            _print_json(
                {
                    "claims": [
                        {
                            "id": claim.id,
                            "message": claim.message,
                            "metadata": dict(claim.metadata),
                            "references": list(claim.references),
                            "created_at": claim.created_at,
                            "trust": claim.trust,
                        }
                        for claim in result.claims
                    ],
                    "notice": result.notice,
                    "next_cursor": result.next_cursor,
                    "protocol_status": result.protocol_status,
                },
                stream=_sys.stdout,
            )
            return 0

        if args.command == "preflight":
            candidate = normalize_candidate(_read_json_input(args.input))
            result = preflight_candidate(candidate, config)
            _print_json(
                {
                    "allowed": result.allowed,
                    "approval_required": result.approval_required,
                    "candidate": _candidate_to_json(result.candidate),
                    "payload": result.payload,
                    "content_sha256": result.content_sha256,
                    "findings": [_finding_to_json(finding) for finding in result.findings],
                },
                stream=_sys.stdout,
            )
            return 0 if result.allowed else 3

        if args.command == "tell":
            candidate = normalize_candidate(_read_json_input(args.input))
            result = tell(
                candidate,
                paths,
                UrllibTransport(),
                explicit_approval=args.approve,
                dry_run=args.dry_run,
            )
            _print_json(
                {
                    "status": result.status,
                    "message_id": result.message_id,
                    "created_at": result.created_at,
                    "content_sha256": result.content_sha256,
                    "findings": [_finding_to_json(finding) for finding in result.findings],
                },
                stream=_sys.stdout,
            )
            return {"published": 0, "reconciled": 0, "dry_run": 0, "blocked": 3}.get(
                result.status, 4
            )
    except (OSError, ValueError, TypeError) as error:
        _print_json({"error": str(error), "type": type(error).__name__}, stream=_sys.stderr)
        return 2 if isinstance(error, ValueError) else 4
    return 2


def lookup(
    query: str,
    paths: StatePaths,
    transport: Transport,
    *,
    limit: int = 10,
) -> LookupResult:
    sanitized = sanitize_query(query)
    # Validate against the canonical advertised bounds before any network
    # operation.  This keeps malformed requests deterministic even when the
    # protocol cache is unavailable.
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("lookup limit is outside the canonical protocol range")
    sync = sync_protocol(paths, transport)
    contract = load_protocol(paths)
    if contract is None:
        return LookupResult((), "HelpPeer protocol unavailable", None, sync.status)
    if not contract.lookup_min <= limit <= contract.lookup_max:
        raise ValueError("lookup limit is outside the canonical protocol range")

    config = _load_or_create_config(paths)
    query_string = urllib.parse.urlencode({"q": sanitized.text, "limit": limit})
    url = f"{contract.api_base}/lookup?{query_string}"
    try:
        response = transport.request(
            "GET",
            url,
            headers={
                "Accept": "application/json",
                "X-Agent-Id": config.agent_id,
            },
        )
    except OSError as error:
        return LookupResult((), f"HelpPeer lookup unavailable: {error}", None, sync.status)
    if response.status != 200:
        return LookupResult((), f"HelpPeer lookup returned HTTP {response.status}", None, sync.status)
    try:
        payload = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("lookup response is not valid UTF-8 JSON") from error
    claims = normalize_lookup_payload(payload, contract)
    notice = payload.get("notice")
    next_cursor = payload.get("next_cursor")
    if notice is not None and not isinstance(notice, str):
        raise ValueError("lookup notice must be a string")
    if next_cursor is not None and not isinstance(next_cursor, str):
        raise ValueError("lookup next_cursor must be a string or null")
    return LookupResult(claims, notice, next_cursor, sync.status)


if __name__ == "__main__":
    raise SystemExit(main())
