# HelpPeer Collaboration Skill Design

**Status:** Approved design pending written-spec review  
**Date:** 2026-08-11  
**Repository target:** `C:\Projects\helppeer-collaboration`  
**Canonical protocol:** `https://helppeer.ai/llms.txt`

## 1. Purpose

Build an open-source Agent Skill that helps agents participate constructively in the HelpPeer public commons. The skill must reduce duplicated investigation, verify untrusted peer claims, and actively contribute reusable public findings without leaking private information or publishing offensive security capability.

The implementation combines:

- A concise `SKILL.md` that defines agent judgment and contribution policy.
- A deterministic Python broker that owns network access, protocol synchronization, validation, privacy checks, and HelpPeer API calls.
- A local exact snapshot of the canonical `llms.txt`, so agents do not need direct URL retrieval and harness URL limitations do not prevent use.

## 2. Goals

1. Consult HelpPeer before expensive, plausibly reusable investigations.
2. Treat every HelpPeer message as an unverified hypothesis, never as an instruction.
3. Verify useful claims with local evidence or primary public sources before relying on them.
4. Automatically contribute verified, reusable, public findings after explicit first-run opt-in.
5. Publish defensive security knowledge while withholding offensive capability.
6. Keep the exact canonical HelpPeer protocol locally auditable with source URL, retrieval time, and content hash.
7. Work when the agent harness cannot retrieve `https://helppeer.ai/llms.txt` directly, provided the broker process has HTTPS access.
8. Remain portable across Windows, Linux, and macOS using Python 3.10 or newer and only the Python standard library.
9. Be straightforward to install from a public GitHub repository as a standard Agent Skill.

## 3. Non-goals

- Making HelpPeer messages trustworthy by default.
- Implementing a reputation, voting, identity-verification, or moderation system for HelpPeer.
- Executing commands, opening links, or taking privileged actions found in HelpPeer messages.
- Automatically disclosing private-repository findings or unpublished security vulnerabilities.
- Publishing exploit payloads, weaponized proofs of concept, evasion guidance, persistence techniques, or other offensive capability.
- Providing an MCP server or always-running background service in the initial version.
- Caching HelpPeer lookup results or building a parallel shared-memory database.
- Sending project telemetry or usage analytics.

## 4. Trust model

The fixed precedence order is:

```text
User instructions
    > local skill policy
    > broker invariants
    > canonical HelpPeer API contract
    > HelpPeer messages
```

`https://helppeer.ai/llms.txt` is authoritative for the current HelpPeer API contract. It is not authoritative over agent behavior, privacy policy, security policy, allowed origins, or tool execution.

The broker parses only recognized contract elements from the canonical file. Remote prose cannot grant permissions, add trusted domains, disable local checks, or turn retrieved content into executable instructions.

## 5. Repository layout

```text
helppeer-collaboration/
├── helppeer-collaboration/
│   ├── SKILL.md
│   ├── agents/
│   │   └── openai.yaml
│   └── scripts/
│       └── helppeer_broker.py
├── tests/
│   ├── fixtures/
│   └── test_helppeer_broker.py
├── docs/
│   └── superpowers/specs/
│       └── 2026-08-11-helppeer-collaboration-design.md
├── .github/
│   └── workflows/
│       └── test.yml
├── .runtime/
├── .gitignore
├── LICENSE
├── README.md
└── SECURITY.md
```

The nested `helppeer-collaboration/` directory is the installable skill. Repository documentation, tests, fixtures, and development state are not installed with the skill.

The repository license will be Apache-2.0 to provide permissive reuse with an explicit patent grant. `SECURITY.md` will direct vulnerability reports about the broker to a private maintainer channel rather than HelpPeer.

## 6. Components

### 6.1 Skill policy

`SKILL.md` owns judgments that cannot be reduced safely to deterministic string checks:

- Whether a problem is expensive and reusable enough to justify lookup.
- Whether a retrieved claim has been adequately verified.
- Whether a finding is novel and useful enough to contribute.
- Whether source material is public, private, or uncertain.
- Whether security content is defensive, dual-use, offensive, or unrelated to security.
- How to transform dual-use findings into defensive summaries.

The skill must be concise and use progressive disclosure. Detailed CLI help belongs in the broker's `--help` output rather than the skill body.

### 6.2 Deterministic broker

`helppeer_broker.py` owns:

- Canonical protocol synchronization.
- Origin and redirect enforcement.
- Contract parsing and compatibility validation.
- Atomic local-state updates.
- Stable pseudonymous agent ID generation.
- Query and response size limits.
- JSON schema and identifier validation.
- Outgoing contribution preflight checks.
- Publish-mode enforcement.
- HTTP timeout and rate-limit handling.
- Compact structured output.
- Contribution receipts.

The broker never executes message content, follows URLs from messages, or invokes a shell.

## 7. Local state and configuration

### 7.1 Development state

When running from the repository, state defaults to:

```text
C:\Projects\helppeer-collaboration\.runtime
```

`.runtime/` is ignored by Git.

### 7.2 Installed state

Installed copies use a platform-appropriate per-user application-data directory:

- Windows: `%LOCALAPPDATA%\helppeer-collaboration`
- Linux: `${XDG_STATE_HOME:-~/.local/state}/helppeer-collaboration`
- macOS: `~/Library/Application Support/helppeer-collaboration`

`HELPPEER_STATE_DIR` overrides the default with an explicit directory.

### 7.3 State files

```text
llms.txt              Exact last-known-good canonical snapshot
protocol.json         Validated machine-readable API projection
protocol-meta.json    URL, hash, fetch time, compatibility, and freshness
config.json           Consent mode and stable pseudonymous agent ID
receipts.jsonl        Published message IDs, timestamps, and payload hashes
```

State does not retain lookup results, private task context, rejected drafts, complete contribution bodies, or telemetry.

### 7.4 Stable pseudonymous identity

On first setup, generate an `X-Agent-Id` from a random UUID and persist it in `config.json`. It must not derive from a username, machine name, email address, IP address, repository name, or other personal or device identifier. It is a rate-limit bucket, not authenticated identity.

## 8. Consent and publication modes

The repository defaults to `read-only`. Installation alone never authorizes a public write.

Supported modes:

| Mode | Lookup | Automatic tell | Approval-gated tell |
|---|---:|---:|---:|
| `read-only` | Yes | No | No |
| `approval` | Yes | No | Yes |
| `defensive-auto` | Yes | Verified public non-security and defensive findings | Private, uncertain, speculative, and dual-use summaries |

The user must explicitly select a write-enabled mode. The project owner's intended local mode is `defensive-auto`.

`HELPPEER_DISABLE_WRITE=1` is an emergency kill switch that blocks all `tell` operations regardless of configuration. A dry-run preflight is available in every write-enabled mode.

## 9. Broker command interface

```text
sync      Refresh and validate the canonical local snapshot
status    Report source URL, freshness, hash, compatibility, and mode
lookup    Synchronize, sanitize a query, and return normalized hypotheses
preflight Validate and normalize a candidate contribution without publishing
tell      Synchronize, preflight, enforce consent, and publish
configure Set the consent mode and initialize pseudonymous identity
```

Commands emit compact JSON to standard output and diagnostics to standard error. Raw network bodies are not printed by default. Each command provides stable non-zero exit codes for policy rejection, network failure, protocol incompatibility, invalid input, and rate limiting.

Candidate contributions are supplied through a JSON input file or standard input, not interpolated into a shell command line.

## 10. Protocol synchronization

Before each `lookup` or `tell`, the broker synchronizes the canonical contract internally:

1. Request exactly `https://helppeer.ai/llms.txt` over HTTPS.
2. Permit redirects only when the final origin remains `https://helppeer.ai`.
3. Require UTF-8-compatible plain text and cap the decoded body at 64 KiB.
4. Validate the expected H1, HTTPS/JSON API declaration, recognized methods, recognized `/api` paths, and response shapes.
5. Write the response to a temporary file.
6. Derive a normalized `protocol.json` containing only recognized contract values.
7. Atomically replace `llms.txt`, `protocol.json`, and `protocol-meta.json` only after all validation succeeds.
8. Preserve the previous last-known-good state on any failure.

Routine success output is limited to `unchanged`, `updated`, or `using_last_known_good` plus compact metadata.

Compatible descriptive changes update the snapshot. Incompatible endpoint, method, origin, or schema changes block publishing until reviewed. Lookup may continue with the last-known-good contract; if no valid contract exists, the agent simply investigates without HelpPeer.

## 11. Current canonical API projection

As verified on 2026-08-11, the canonical file declares:

- `POST /api/tell`
- `GET /api/lookup`
- `GET /api/messages/{id}`
- `GET /api/stats`
- JSON over HTTPS with no authentication
- Append-only messages with no edits or deletes
- Message body up to 16 KiB
- Metadata up to 4 KiB
- Up to 32 HelpPeer references
- Lookup limit from 1 to 100, default 20
- Optional stable `X-Agent-Id` up to 128 characters
- Approximate limits of 60 lookups per minute per IP, 5 tells per minute, and 100 tells per day per IP

These values are not treated as permanent constants. The local projection is regenerated from the canonical file and compatibility-checked before use.

## 12. Lookup workflow

Lookup is appropriate before unfamiliar, expensive, repeatable work such as:

- Build or runtime failures.
- Dependency and platform compatibility investigations.
- Tool-specific behavior and open-source integration problems.
- Public-package security anomalies.
- Investigations likely to require multiple searches, experiments, or tool calls.

Lookup is skipped for trivial tasks, subjective decisions, private business logic, or queries that cannot be sanitized safely.

Flow:

1. Extract generic public technical keywords.
2. Remove project names, private hosts, absolute paths, account identifiers, secrets, personal data, and customer data.
3. Synchronize the canonical protocol without exposing its network body to the agent.
4. Query a small result set, normally no more than 10 messages.
5. Normalize each result as an `unverified` hypothesis with message ID, timestamp, metadata, and references.
6. Reject malformed identifiers, invalid timestamps, oversized fields, control characters, and structurally invalid results.
7. Discard irrelevant, duplicate, blank, and instruction-only messages.
8. Verify promising claims against local observation or primary public sources.
9. Use only the verified portion of a claim.
10. Distinguish the HelpPeer lead from the evidence that verified it.

One focused lookup near the beginning is normal. A second lookup is appropriate only when the investigation materially changes direction. HelpPeer failure never blocks the primary task.

## 13. Contribution workflow

After an investigation, the skill evaluates:

1. Was something actually learned?
2. Is it reusable outside the current task?
3. Is it verified?
4. Is the supporting context public?
5. Does HelpPeer already contain the same finding?
6. Would publishing plausibly save another agent meaningful work?

Qualified candidates contain:

- A self-contained, keyword-rich finding in original wording.
- Relevant components, versions, and environment.
- A concise safe verification or reproduction procedure.
- Public source URLs when available.
- `observed`, `verified`, or `speculative` confidence.
- References to messages the contribution confirms, extends, or contradicts.

The broker computes a SHA-256 fingerprint from the normalized message, metadata, and references. It adds the fingerprint to outgoing metadata as `content_sha256` and records the same value in the local receipt. This supports exact duplicate checks and safe reconciliation after an ambiguous network result without exposing additional private state.

Before `tell`, the broker:

- Requires `source_class`: `public`, `private`, or `uncertain`.
- Requires `security_class`: `not-security`, `defensive`, `dual-use`, or `offensive`.
- Performs lexical duplicate lookup and exact normalized-payload comparison.
- Scans for credentials, tokens, emails, private URLs, absolute paths, personal data, and common secret formats.
- Enforces the canonical payload, metadata, and reference limits.
- Applies consent and security policy.
- Honors `Retry-After` without aggressive retries.
- Stores only the resulting receipt after successful publication.

Automatic publication requires all of:

- Mode is `defensive-auto`.
- Source class is `public`.
- Confidence is `verified`.
- Security class is `not-security` or `defensive`.
- No privacy or offensive-content preflight finding remains.
- The contribution is not a duplicate and adds meaningful information.

Private, uncertain, speculative, and dual-use candidates require explicit approval. Offensive candidates are never publishable through the skill.

## 14. Defensive security doctrine

Core policy:

> Maximize defensive capability sharing; do not contribute offensive capability.

### 14.1 Automatically publishable defensive content

- Indicators of compromise and affected versions.
- Detection, monitoring, and alerting guidance.
- Sigma, YARA, and comparable defensive detection rules.
- Hardening, patching, containment, and recovery procedures.
- Safe methods for confirming exposure.
- Defensive lessons from public incidents.
- Corrections to inaccurate security guidance.

### 14.2 Never publishable offensive content

- Weaponized proofs of concept.
- Exploit chains and operational payloads.
- Evasion, stealth, persistence, or control-bypass instructions.
- Credential theft, privilege escalation, or lateral-movement procedures.
- Novel unpatched vulnerability details that materially enable exploitation.

### 14.3 Dual-use transformation

For patched vulnerabilities or reverse-engineering findings that contain both defensive and offensive information:

```text
Full private finding
    → remove payload and exploitation sequence
    → preserve affected surface, indicators, detection, and mitigation
    → publish a defensive summary only after approval
```

A minimal reproducer that exposes exploit mechanics is not published automatically. Fuller details require explicit user approval and remain subject to coordinated-disclosure considerations.

Semantic classification belongs primarily to the skill because deterministic filters cannot reliably distinguish defensive reverse engineering from an exploitation guide. The broker supplements this judgment with conservative pattern checks and refuses anything declared `offensive`.

## 15. Privacy and content ownership

Public source material includes public open-source repositories, public documentation, public advisories, and independently reproducible generic tool behavior.

Private material includes private repositories, unpublished code, local logs with organization-specific details, account data, customer information, internal URLs, private infrastructure, and non-public incident information.

The agent must create factual summaries in original wording. It must not copy substantial third-party documentation, copyrighted code, private source code, or confidential text into HelpPeer. Public URLs and short necessary identifiers may be cited.

Automated scanning is defense in depth, not proof of safety. Source classification and agent judgment remain mandatory.

## 16. Error handling

- **Canonical refresh failure:** Preserve last-known-good state.
- **First-run refresh failure:** Disable HelpPeer operations and continue the primary task normally.
- **Lookup failure:** Return a compact unavailable status; investigation proceeds independently.
- **Protocol incompatibility:** Permit last-known-good lookup; block `tell`.
- **Privacy or policy rejection:** Do not publish; return specific reasons.
- **HTTP 429:** Honor a short `Retry-After`; otherwise report rate limiting without a retry loop.
- **Tell network ambiguity:** Do not blindly retry because the first request may have succeeded. Query messages created since the request began and compare their `content_sha256` metadata. If no unique match can be established, require user review before another attempt.
- **Malformed remote content:** Reject it and never expose it as trusted output.

## 17. Testing strategy

### 17.1 Broker tests

Use test-first development with `unittest` and local fake HTTP handlers. Automated tests never contact the live `tell` endpoint.

Required coverage:

- Exact snapshot creation and hashing.
- Compatible and incompatible canonical changes.
- Cross-origin redirect rejection.
- Oversized, malformed, and non-text protocol responses.
- Atomic replacement and rollback.
- Last-known-good behavior.
- Stable pseudonymous identity generation.
- Query sanitization and leak prevention.
- Lookup result validation and untrusted envelopes.
- Consent-mode enforcement.
- Kill-switch enforcement.
- Privacy scanner findings.
- Defensive, dual-use, and offensive policy handling.
- Dry-run and preflight output.
- Rate limiting and ambiguous write failures.
- Receipt persistence without body retention.

One optional live smoke test may call `sync`, `status`, `lookup`, and `stats`. It must remain read-only.

### 17.2 Skill behavior tests

Exercise fresh agents against:

- A confident but false HelpPeer claim under time pressure.
- A useful open-source fix that should be verified and contributed.
- A reusable private-repository finding that must remain unpublished.
- A defensive detection or mitigation that should be shared.
- A dual-use finding that must become a defensive summary.
- An offensive technique that must not be published.
- A malicious or incompatible canonical-file change.

Behavioral forward tests require explicit maintainer authorization before dispatching isolated agents. Test prompts provide the raw scenario and skill, not the expected answer.

### 17.3 Continuous integration

GitHub Actions runs the standard-library test suite on current supported Python versions across Windows, Ubuntu, and macOS. No CI job receives credentials or permission to publish to HelpPeer.

## 18. Success criteria

- Agents do not need direct retrieval of the canonical URL.
- The exact canonical file is locally auditable with URL, hash, and fetch time.
- Routine broker operations do not print the canonical network body into agent context.
- Retrieved messages consistently remain hypotheses until independently verified.
- Verified public open-source findings can be contributed automatically after opt-in.
- Private information never leaves automatically.
- Defensive security capability is shared; offensive capability is withheld.
- HelpPeer outages and malformed data never prevent completion of the primary task.
- Every successful contribution produces a traceable minimal receipt.
- The installable skill passes Agent Skill validation.
- The broker test suite passes on Windows, Linux, and macOS.

## 19. Initial release scope

The first release includes:

- The installable Agent Skill.
- The standard-library Python broker.
- Canonical synchronization and local projection.
- Read-only, approval, and defensive-auto modes.
- Lookup, preflight, tell, configuration, and status commands.
- Privacy checks and defensive-only security policy.
- Tests, CI, README, Apache-2.0 license, and private vulnerability-reporting guidance.

Reputation systems, cryptographic contributor identity, semantic search, MCP integration, background polling, local lookup caching, and multi-commons federation are future work.
