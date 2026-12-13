# Changelog

All notable changes to `presidio-hardened-x402-mcp` will be documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

Nothing yet.

## [0.6.0] — UNRELEASED

The parent library moves to `presidio-hardened-x402>=0.17.0,<0.18.0` (was
`>=0.15.0,<0.16.0`). This release also carries the fixes prepared as 0.5.1,
which was never published.

### Security

- **`screen_payment_metadata` refuses entities regex mode cannot detect.** With the
  default `PRESIDIO_X402_MCP_MODE=regex`, asking for `PERSON`, `LOCATION` or another
  NER-only entity returned the field as clean with the value still in it. It now raises
  `ValueError` naming the entities and `PRESIDIO_X402_MCP_MODE=nlp`. The tool's
  description no longer claims it detects names in regex mode.
- **Parent floor 0.17.0.** The policy and replay tools inherit 0.17.0's canonical
  endpoint keys, refund-once spend handling and the parent's other payment-integrity
  fixes; 0.16.0 brought spec-conformant offer parsing and regex mode's
  `unsupported_entities`, which the refusal above relies on.

- **`PRESIDIO_X402_MCP_PER_ENDPOINT_JSON` fails closed at startup (#106).** Keys were
  passed to the parent unchecked, and the parent matches a prefix on exact scheme and
  host, so a bare hostname such as `api.foo.com` (the README's own example) matched no
  URL and the cap was silently ignored. Malformed JSON was logged and the server ran
  with no per-endpoint caps at all. The server now refuses to start
  (`ConfigurationError`) unless the value is a JSON object whose keys are http(s) URL
  prefixes with a non-empty lower-case host and no userinfo, query or fragment, and
  whose values are finite numbers >= 0 (a quoted plain decimal such as `"5.00"` is still
  accepted); duplicate keys are refused too. **Breaking** for configurations with
  bare-hostname or upper-case-host keys, or malformed JSON. Those caps were never
  enforced; write keys as `https://host[/path]`.

### Fixed

- README per-endpoint example now uses `https://api.foo.com` (#106).
- README no longer labels gate-certificate parents "unreleased"; they shipped in
  0.4.0 (#103).
- The gate-expiry log-once flag is a `threading.Event` instead of a module global
  written through `global`, which clears CodeQL `py/unused-global-variable`.

## [0.5.0] — 2026-11-29

Moves to the parent's 0.15 line: the gate-certificate loader now comes from
`presidio_x402.gate`, and the lock ships `presidio-hardened-x402` 0.15.1.

### Security

- Removed the three `cryptography` audit waivers (PYSEC-2026-3552/3553/3554):
  `presidio-anonymizer` 2.2.366 requires `cryptography>=50`, so fresh installs resolve the
  fixed line. Audit waivers now live in `audit-exceptions.txt`, which CI reads with an expiry.
- Raised the `mcp[cli]` floor to `>=2.2.0,<3.0.0` so fresh installs cannot
  resolve 2.0.x/2.1.x, affected by GHSA-w4fh-qvv9-3v23, GHSA-5h93-6whr-6q8j,
  GHSA-rwrf-2pqf-9j8j and GHSA-84m7-p3x7-pcfv. The lock already pins 2.3.0;
  SECURITY.md documents the minimum SDK version (#96).

### Changed

- **Gate-certificate loader comes from presidio-hardened-x402 0.15.0.** `presidio_x402_mcp.gate`
  is removed; the server uses `presidio_x402.gate`, the port of this package's loader that
  x402 0.15.0 ships (same verifier, OPEN-only rule, earliest `not_after`, bounded reads and
  ADR-0006 identity), so both packages name a gate from one implementation. The dependency
  moves to `presidio-hardened-x402>=0.15.0,<0.16.0`, and the `[gate]` extra now pulls
  `presidio-hardened-x402[gate]`. `PRESIDIO_X402_MCP_GATE_CERTIFICATE` behaves as before.
- Lock `presidio-hardened-x402` 0.15.1, which binds payment offers to the requested
  URL, fails closed on malformed offers and checks the token contract (#101).

## [0.4.0] — 2026-11-07

### Changed

- **Python 3.11 is now the minimum** (`requires-python = ">=3.11"`). Python 3.10
  reached end of life in October 2026. CI tests 3.11, 3.12 and 3.13. Stay on
  0.3.x if you still run 3.10.
- Depends on `presidio-hardened-x402` 0.14.x, which makes the same change.

### Security

- Dropping 3.10 removes the 3.10-only `filelock` 4.1.0 resolution from `uv.lock`,
  which closes GHSA-v4x8-3wr5-3wq8 (Dependabot #2, HIGH).

### Added

- Gate-certificate parents (#82). With the new `[gate]` extra,
  `PRESIDIO_X402_MCP_GATE_CERTIFICATE` and `PRESIDIO_X402_MCP_GATE_TRUST` name
  the ikigov-assess `gate-certificate@1` the server's payments are authorised
  under. Each certificate is verified at startup with ikigov-assess's
  `verify_certificate` and must be `OPEN`; its ADR-0006 identity
  (`certificate_content_hash`) becomes the top-level `parents` of every
  `payment-decision@1` record. A configured certificate that does not hold stops
  the server, as does a gate configured while signed evidence is off. Past the
  earliest `not_after`, records drop all gate parents and one WARNING is logged;
  gate answers do not change. Unset, behaviour is as in 0.3.0.

### Security

- `certifi` 2026.7.22 → 2026.10.19 in `uv.lock` (PYSEC-2026-4320). The new
  bundle drops emSign ECC Root CA - G3, the root behind the eMudhra intermediates
  with trivially recoverable keys (Mozilla bug 2083449). certifi is a runtime
  dependency through presidio-hardened-x402 and httpx, and Python HTTPS clients
  do not check revocation. PyPI installs already resolve the current certifi;
  this updates locked installs.
- Locked `mcp` 2.1.1 → 2.3.0 (CVE-2026-59951), its `pyjwt` 2.13.0 → 2.15.1
  (PYSEC-2026-4140..4152, PYSEC-2026-4183, GHSA-pxh4-856f-4h89) and
  `opentelemetry-api` 1.44.0 → 1.45.1 (CVE-2026-114603). The `mcp[cli]>=2.0.0,<3.0.0`
  range is unchanged.

## [0.3.0] — 2026-10-18

### Added

- **Signed `payment-decision@1` evidence from every tool decision.** The HMAC
  audit log can be checked only by whoever holds the chain key; these records
  can be checked by anyone with the public key. All three tools, on allow and
  block, now build and sign a record through the parent library
  (`build_payment_decision_content`, `build_decision_evidence`) and append it to
  `PRESIDIO_X402_MCP_DECISION_PATH`, next to the audit log. Responses carry the
  `decision_ref`; the two gates accept an optional `prior_decision_refs` list
  (refs this process issued) to link one payment's decisions. Key from
  `PRESIDIO_X402_MCP_EVIDENCE_KEY_FILE` or the parent's
  `PRESIDIO_X402_EVIDENCE_KEY`; `ed25519` or `hmac-sha256`. Without a key the
  server behaves as 0.2.x and warns once at startup;
  `PRESIDIO_X402_MCP_REQUIRE_EVIDENCE_KEY=1` refuses to start instead.
  Controls a tool did not run are recorded as `NOT_EVALUATED`, never as a
  pass.

### Changed

- **Parent range `presidio-hardened-x402>=0.13.0,<0.14.0`.** 0.13.0 adds the
  `NOT_EVALUATED` control verdict the records depend on. `uv.lock` is refreshed
  once 0.13.0 is on PyPI.
- **`check_payment_policy` hands the parent only the redacted URL.** The raw
  URL used to reach `PolicyEngine`, whose violation and debug logs printed it
  to stderr. If URL screening fails the gate now denies without recording
  spend, instead of evaluating limits against a placeholder.
- Version 0.3.0 (`pyproject.toml`, `__init__`). `server.json` stays at 0.2.0
  until the release, so a manual registry publish cannot advertise an
  unpublished version.

### Fixed

- **Releases reach the MCP Registry again.** The registry had stayed on 0.1.1:
  `server.json`'s description was 102 characters against a 100-character limit
  (HTTP 422), and the device login stopped granting the `io.github.presidio-v`
  namespace. The description is shortened, and a new `mcp-registry.yml` workflow
  publishes with GitHub OIDC after every PyPI release, or on demand.

## [0.2.0] — 2026-09-29

### Documentation

- README *Composability*: state what the three gates cannot see — a request body
  the agent synthesised for a POST route whose catalogue entry publishes no
  request example — and the posture (stop at the 402 quote; do not invent a
  body). Cites the MCRI #001 measurement (18.9% of listed POST routes, 1 Sep
  2026) that makes the case non-hypothetical.

### Added

- **Tools emit audit events** (#40). The `AuditLog` was constructed at startup
  but never written. All three tools now call `_AUDIT.emit()` for allowed and
  blocked outcomes: `screen_payment_metadata` emits `PII_REDACTED` or
  `PAYMENT_ALLOWED` in in-process mode, recording the already-redacted URL;
  `check_payment_policy` emits `PAYMENT_ALLOWED` or `POLICY_BLOCKED`;
  `check_payment_replay` emits `PAYMENT_ALLOWED` or `REPLAY_BLOCKED`. Tests assert
  that no raw PII reaches the record.

### Changed

- **Parent ceiling widened to `presidio-hardened-x402>=0.11.1,<0.13.0`.** Parent
  0.12.0 adds opt-in pay-to pinning and a quote-drift limit and raises the
  `cryptography` and `anyio` floors; none of the parent symbols this server
  imports changed. The `>=0.11.1` security floor stays. `uv.lock` now resolves
  parent 0.12.0, which also moves the locked `cryptography` from 49.0.0 to 50.0.1
  (CVE-2026-69247).
- **Migrated to MCP SDK 2.x; `mcp[cli]` requirement is now `>=2.0.0,<3.0.0`** (#44).
  `FastMCP` no longer exists in mcp 2.x; the server is now built on
  `mcp.server.mcpserver.MCPServer`, whose `tool()` and `run(transport="stdio")`
  surfaces are unchanged, so the three tools and their wire behaviour carry over
  as-is. The in-process e2e test was rewritten on `mcp.Client`, replacing the
  removed `mcp.shared.memory.create_connected_server_and_client_session`. Dropping
  mcp 1.x support is a dependency-contract change and warrants a 0.2.0 release.

### Fixed

- **`httpx` is now a declared direct dependency.** `server.py` imports it for remote
  screening mode but relied on the MCP SDK to supply it transitively. mcp 2.x moved its
  HTTP stack to `httpx2`, so a clean install against that SDK major would have had no
  `httpx` module at all and the server would have failed at import. Declaring it removes
  the dependence on another package's private choices. Behaviour is unchanged on mcp 1.x.
- **Corrected the parent-compatibility note in the README**, which still advertised
  `presidio-hardened-x402>=0.9.1,<0.10.0` after v0.1.3 raised the real pin to
  `>=0.11.1,<0.12.0` — the release that closed the percent-encoding redaction bypass.
  A reader checking whether they were exposed would have drawn the wrong conclusion.
- **Widened the unwrapped-parent-surface note in `SECURITY.md`.** It named only the
  v0.9.1 `SLOPaymentBroker`, so it went stale as the parent grew. It now states the
  general rule — clearing the three MCP tools is not evidence any other parent control
  ran — and calls out the v0.11.0 `CapabilityEnforcer` in particular: these tools are a
  budget gate, not an authorization gate, and must not be mistaken for one.

## [0.1.3] — 2026-08-02

### Security

- **Raised the parent floor to `presidio-hardened-x402>=0.11.1,<0.12.0`.** Parent
  releases through v0.11.0 carried a percent-encoding redaction bypass: `PIIFilter`
  detected 0 of 6 percent-encoded email forms, so an address arriving as
  `alice.martin%40example.com` passed through unredacted. `screen_payment_metadata`
  scans `resource_url`, which is by construction a URL and therefore the likeliest
  field to carry an encoded address — this server was among the most exposed
  consumers. No Dependabot PR ever proposed the fix and none could have: the previous
  pin's own `<0.10.0` ceiling excluded every release containing it.
- **The remote screening endpoint must now be HTTPS** (audit finding 1, open since
  2026-06-03). `PRESIDIO_X402_MCP_REMOTE_BASE_URL` was used verbatim, so an `http://`
  value put pre-redaction PII and the `X-API-Key` on the wire in cleartext. Validation
  runs at import and raises, so a misconfigured endpoint stops the server rather than
  silently downgrading to in-process screening. Loopback keeps an `http` carve-out.
- **Least-privilege workflow tokens** (audit finding 2) and **a real CodeQL job**
  (audit finding 8 — `codeql.yml` was named for CodeQL but ran only Bandit, so no
  CodeQL analysis existed and nothing reached code scanning).

### Added

- Atheris fuzz harness over the configuration validators, asserting the TLS invariant
  on every accepted URL rather than only checking for crashes.
- OpenSSF Best Practices silver document set: `GOVERNANCE.md`, `ARCHITECTURE.md`,
  `ASSURANCE.md`, `CONTRIBUTING.md`, `SEMVER.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`,
  `allowed_signers`, and a Scorecard workflow.

### Changed

- `mcp[cli]` floor raised to `>=1.28.1`; `pytest` dev floor to `>=9.1.1`.

## [0.1.2] — 2026-06-22

### Added

- README: "Combined snippet: preflight → screen → pay" subsection under Composability, showing the two-server MCP host config and the agent-side call sequence for composing [x402station-mcp](https://github.com/sF1nX/x402station-mcp) (endpoint safety) with this server (payload safety). Coordinated with the x402station-mcp maintainer; the two projects keep independent signals and reciprocal composition pointers, not mutual endorsements.

### Changed

- Bumped the parent library requirement to `presidio-hardened-x402>=0.7.0,<0.8.0`, matching the released v0.7.0 API surface and pre-1.0 companion-package pinning policy.
- Refreshed README and `server.json` metadata to describe the MCP server as the pre-payment PII/policy/replay gate over the v0.7.x parent library. The tool surface remains intentionally unchanged: `screen_payment_metadata`, `check_payment_policy`, and `check_payment_replay`.
- Documented parent v0.6.0 production key gates (`PRESIDIO_X402_REQUIRE_FINGERPRINT_KEY`, `PRESIDIO_X402_REQUIRE_CHAIN_KEY`) for deployments that must fail startup instead of using per-process keys.

### Security

- Revalidated the MCP wrapper against parent `presidio-hardened-x402` v0.7.0. The newer parent evidence-ref and SLO-broker surfaces are not exposed as MCP tools in this patch release, avoiding accidental payment authorization on raw telemetry.

## [0.1.1] — 2026-05-31

### Added

- README badges (PyPI version, supported Python versions, GitHub release, MIT license, CI status).
- `<!-- mcp-name: io.github.presidio-v/presidio-hardened-x402-mcp -->` HTML comment in README — ownership-verification annotation for the official MCP Registry. The registry verifies PyPI ownership by checking the package description (which is the README at publish time) for this string. Required for canonical-registry submission, which is the upstream that PulseMCP and other registries ingest from.

### Notes

- No functional code changes. The version bump is required because PyPI does not allow re-uploading the same version, and the README annotation only takes effect when re-published.

## [0.1.0] — 2026-05-31

Initial public release.

### Added

- FastMCP stdio server exposing three tools that wrap the [`presidio-hardened-x402`](https://pypi.org/project/presidio-hardened-x402/) library:
  - `screen_payment_metadata(resource_url, description, reason, entities?)` — PII detection + redaction. No side effects.
  - `check_payment_policy(resource_url, amount_usd)` — spending-policy gate. Records spend on success.
  - `check_payment_replay(resource_url, pay_to, amount, currency, deadline_seconds)` — fingerprint-based replay detection. Records fingerprint on success.
- Two execution modes:
  - **In-process (default)** — local `PIIFilter`, `PolicyEngine`, `ReplayGuard`. No network, no API key, no quota.
  - **HTTP-proxy (opt-in)** — tool 1 can proxy to a configured screening service via `PRESIDIO_X402_MCP_REMOTE_BASE_URL` + `..._REMOTE_API_KEY`. Returns structured `{error, ...}` on remote failure rather than silently falling back to in-process.
- Wire-contract parity with the v0.4.0 screening-api: field-length caps (`resource_url ≤ 2048`, `description ≤ 4096`, `reason ≤ 4096`) and entity-finding shape are identical.
- Env-var configuration for PII mode, spending policy, replay TTL / Redis URL, audit-file path, log level, and remote screening endpoint.
- `server.json` MCP registry manifest (`registryType: pypi`, `runtimeHint: uvx`).
- `LICENSE` (MIT), `SECURITY.md` (disclosure path + MCP-specific considerations), `PRESIDIO-REQ.md` (requirements baseline).
- CI gates (all required): lint (ruff), test matrix (CPython 3.10–3.13) with coverage ≥ 90%, lockfile drift, dependency audit (`pip-audit`), SAST (`bandit`), secret scan (`gitleaks`).
- Branch protection requiring all 8 CI checks; `enforce_admins: true`; no force-push, no delete.
- Dependabot config for weekly `pip` + `github-actions` updates.

### Notes

- Tools 2 and 3 (`check_payment_policy`, `check_payment_replay`) record state on every call. Invoke each exactly once, immediately before the actual payment.
- Audit-event emission from tools was deferred in this release: the `AuditLog` instance was constructed at startup but tools did not call `_AUDIT.emit()`. Shipped in 0.2.0.
