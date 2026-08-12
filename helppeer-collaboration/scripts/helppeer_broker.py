"""Deterministic local broker for the HelpPeer collaboration skill."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol


CANONICAL_URL = "https://helppeer.ai/llms.txt"
CANONICAL_ORIGIN = "https://helppeer.ai"
MAX_PROTOCOL_BYTES = 64 * 1024
MAX_QUERY_CHARS = 512
DEFAULT_MODE = "read-only"
VALID_MODES = {"read-only", "approval", "defensive-auto"}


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


def _load_or_create_config(paths: StatePaths) -> Config:
    try:
        value = json.loads(paths.config.read_text(encoding="utf-8"))
        mode = str(value["mode"])
        agent_id = str(value["agent_id"])
        state_dir = Path(str(value.get("state_dir", paths.root)))
        if mode not in VALID_MODES or not re.fullmatch(r"hp_[A-Za-z0-9-]{16,128}", agent_id):
            raise ValueError("invalid HelpPeer configuration")
        return Config(mode=mode, agent_id=agent_id, state_dir=state_dir)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        paths.root.mkdir(parents=True, exist_ok=True)
        config = Config(
            mode=DEFAULT_MODE,
            agent_id=f"hp_{uuid.uuid4().hex}",
            state_dir=paths.root,
        )
        _atomic_write(
            paths.config,
            json.dumps(
                {
                    "mode": config.mode,
                    "agent_id": config.agent_id,
                    "state_dir": str(config.state_dir),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            ).encode("utf-8"),
        )
        return config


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
        _validate_canonical_url(contract.source_url)
        return contract
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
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
