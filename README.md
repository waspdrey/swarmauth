<div align="center">

# SwarmAuth

### Zero-trust, execution-boundary authorization for autonomous AI agents

**Signed, short-lived, capability-scoped tokens that decide whether a tool call may run before it runs.**

[![PyPI](https://img.shields.io/pypi/v/swarmauth?label=PyPI&logo=pypi&logoColor=white)](https://pypi.org/project/swarmauth/)
[![Python](https://img.shields.io/pypi/pyversions/swarmauth?logo=python&logoColor=white)](https://pypi.org/project/swarmauth/)
[![npm](https://img.shields.io/npm/v/swarmauth?label=npm&logo=npm&logoColor=white)](https://www.npmjs.com/package/swarmauth)
[![CI](https://github.com/waspdrey/swarmauth/actions/workflows/ci.yml/badge.svg)](https://github.com/waspdrey/swarmauth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[![Ed25519](https://img.shields.io/badge/signatures-Ed25519-2ea44f)](SPEC.md#31-header)
[![Token TTL](https://img.shields.io/badge/token%20TTL-%E2%89%A430s-2ea44f)](SPEC.md#4-verification-algorithm)
[![Spec](https://img.shields.io/badge/spec-JCT%200.1.0--draft-blue)](SPEC.md)
[![Test vectors](https://img.shields.io/badge/cross--language-test%20vectors-blue)](spec/test-vectors/)
[![Typed](https://img.shields.io/badge/typing-py.typed%20%7C%20mypy%20strict-blue?logo=python&logoColor=white)](swarmauth/py.typed)
[![Lint: Ruff](https://img.shields.io/badge/lint-ruff-261230?logo=ruff&logoColor=white)](https://github.com/astral-sh/ruff)

[![TypeScript](https://img.shields.io/badge/TypeScript-SDK-3178C6?logo=typescript&logoColor=white)](ts/)
[![JavaScript](https://img.shields.io/badge/JavaScript-ESM%2C%20zero%20deps-F7DF1E?logo=javascript&logoColor=black)](js/)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](go/)
[![Redis](https://img.shields.io/badge/Redis-shared%20limits%20%26%20revocation-DC382D?logo=redis&logoColor=white)](#scaling-beyond-one-process)
[![MCP](https://img.shields.io/badge/MCP-tool%20guard-000000)](#frameworks-and-protocols)
[![OAuth](https://img.shields.io/badge/OAuth%20%7C%20WIMSE%20%7C%20Entra-adapters-555555)](#frameworks-and-protocols)

[Quickstart](#quickstart) ·
[How it works](#how-it-works) ·
[Features](#features) ·
[SDKs](#sdks-and-language-support) ·
[Spec](SPEC.md) ·
[Threat model](docs/THREAT_MODEL.md) ·
[Changelog](CHANGELOG.md)

</div>

> The LLM can hallucinate. Your money, production cluster, and patient records
> should not have to pay for it.

SwarmAuth turns *"the model asked for this"* into *"this exact agent may call
this exact tool, with these exact limits, for the next few seconds."* The model
never holds an API key or a signing key, and a tool never trusts the model
because it sounds confident. Every side effect sits behind a guard that checks
a signed **JSON Capability Token (JCT)** first. If any check fails, the function
is not called.

```text
prompt injection → model asks for something wild
                 ↓
          SwarmAuth guard  ── verify · scope · limit · revoke · approve
                 ↓
     allowed  /  denied before any side effect
```

---

## Contents

- [Why SwarmAuth](#why-swarmauth)
- [How it works](#how-it-works)
- [Features](#features)
- [Installation](#installation)
- [Quickstart](#quickstart)
- [Production setup](#production-setup)
- [Anatomy of a token](#anatomy-of-a-token)
- [Delegation and attenuation](#delegation-and-attenuation)
- [Usage limits](#usage-limits)
- [Revocation](#revocation)
- [Human approval](#human-approval)
- [Final-consequence authorization](#final-consequence-authorization)
- [Evidence: decisions and signed receipts](#evidence-decisions-and-signed-receipts)
- [Frameworks and protocols](#frameworks-and-protocols)
- [Control plane](#control-plane)
- [Scaling beyond one process](#scaling-beyond-one-process)
- [SDKs and language support](#sdks-and-language-support)
- [Command-line diagnostics](#command-line-diagnostics)
- [Error codes](#error-codes)
- [Security model](#security-model)
- [Benchmark: does it stop anything?](#benchmark-does-it-stop-anything)
- [Specification and interoperability](#specification-and-interoperability)
- [Related work](#related-work)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Project status](#project-status)
- [License](#license)

---

## Why SwarmAuth

LLMs are useful, probabilistic, and very good at confidently following
instructions hidden in documents, tickets, web pages, and tool output. That is
not a reason to stop building agent systems. It is a reason to put a hard
boundary around side effects.

SwarmAuth does **not** try to detect prompt injection. It assumes the model may
be compromised and asks a more useful question:

> Even if the model is wrong, can it still move money, deploy code, delete
> data, or exfiltrate secrets?

The answer should be *"only if the runtime authorization says yes."*

| Without SwarmAuth | With SwarmAuth |
| --- | --- |
| The agent holds a long-lived API key | The agent holds nothing; the runtime attaches a token that expires within 30 seconds |
| Any tool the key reaches is callable | Only the capabilities named in the token are callable |
| Limits live in prompts | Call counts, budgets, rate limits and pinned parameters are enforced at the boundary |
| A sub-agent inherits everything | A delegate gets one narrower child token, charged against the parent's limits |
| Revocation means rotating a key | One token, or a whole delegation tree, is revoked at once |
| Logs say "the agent did it" | Decision records and Ed25519-signed receipts show who was allowed to do what, and why |

---

## How it works

![Animated SwarmAuth architecture](docs/architecture.svg)

_The animation is decorative; the Mermaid diagram below is the readable,
copyable version._

```mermaid
flowchart LR
    A[Agent + LLM] --> R[Runtime keeps token hidden]
    I[Issuer + policy] -. signs short-lived JCT .-> R
    R --> G[SwarmAuth guard]
    G --> S[Verify Ed25519 signature]
    S --> E[Check lifetime]
    E --> V[Check revocation]
    V --> L[Audience, capability, pins and limits]
    L --> H{Human approval required?}
    H -->|No| T[Tool executes]
    H -->|Yes| Q[Authenticated reviewer]
    Q -->|Approve| T
    Q -->|Reject| X[Denied: no side effect]
```

Every guarded call runs the same checks, in this order. A failure at any step
stops the call before the function body runs:

```text
parse strictly → verify signature → check lifetime (≤30s, ≤2s leeway)
→ check revocation → bind audience → check capability → match pinned params
→ reserve usage atomically → (optional) require human approval → call the function
```

| Component | Job |
| --- | --- |
| **Agent + LLM** | Suggests what to do. May be wrong or manipulated. Never sees a key or a token. |
| **Issuer + `IssuerPolicy`** | Holds the private key and refuses to mint anything outside its configured grants. |
| **Runtime** | Attaches the token with `use_token` outside the model's view; the tool schema never grows a `token` argument. |
| **Guard** | Verifies and enforces the token at the execution boundary. |
| **Usage tracker / revocation store** | Hold the state that makes single-use, budget, rate and revocation checks real. |
| **Human approval** | Pauses high-consequence actions until an authenticated reviewer decides. |
| **Tool** | Runs only after every required check passes. |

---

## Features

| Area | What you get |
| --- | --- |
| **Tokens** | Ed25519-signed JCTs, canonical JSON, no algorithm negotiation, 30-second verifier-enforced lifetime ceiling (10 s default), strict claim schema |
| **Scoping** | Audience binding, exact and `prefix:*` capabilities, pinned parameters with type-strict JSON equality |
| **Limits** | `max_calls`, `max_amount_usd`, `rate_limit_per_min`, enforced atomically; fail closed when a limit cannot be enforced |
| **Delegation** | One-hop attenuation (`dlg` / `prf`); children can only narrow; parent limits are shared by every child |
| **Revocation** | Token-level and cascading delegation-tree revocation keyed by issuer and `jti`; key-level revocation and rotation via `KeyRegistry` |
| **Issuance policy** | `IssuerPolicy` / `Grant` refuse out-of-policy tokens at mint time; loadable from a trusted JSON file |
| **Human approval** | Signed, expiring, single-use approval links; Slack, email (SMTP) and webhook channels; WSGI review endpoint behind SSO |
| **Finality** | `FinalConsequenceAuthorizer` re-checks target, payload, resource version, approval, revocation and runtime identity right before commit |
| **Envelopes** | AAE-style `MANDATE` / `CONSTRAINTS` / `VALIDITY` envelopes with purpose, exclusions, accountable owner and stable digests |
| **Execution identity** | Pluggable TPM, TEE, SPIFFE, WebAuthn and cloud-attestation validators; AgentCA + EAT trust-domain verifier |
| **Evidence** | Safe allow/deny decision records (JSONL sink, viewer) and Ed25519-signed decision and outcome receipts chained by hash |
| **Frameworks** | LangChain, CrewAI, AutoGen / ag2, MCP tools, plain callables |
| **Identity adapters** | OAuth delegation, WIMSE workloads, Microsoft Entra Agent ID / OBO |
| **Control plane** | Agent/tool registry, tenants, RBAC, OIDC principals, SQLite persistence, backups, WSGI API |
| **Scale-out** | Redis usage tracker and revocation store with optimistic locking (WATCH / MULTI / EXEC) |
| **Languages** | Python (reference), TypeScript, JavaScript, Go, all checked against shared byte-exact test vectors |
| **Tooling** | Offline `inspect` / `verify` / `policy-check` CLI, SwarmBench prompt-injection benchmark |

---

## Installation

```bash
pip install swarmauth          # Python 3.10 – 3.13
npm install swarmauth          # JavaScript: Node.js 18+, ESM, no runtime dependencies
```

Optional Python extras:

| Extra | Installs | Use it for |
| --- | --- | --- |
| `swarmauth[redis]` | `redis>=5.0` | `RedisUsageTracker`, `RedisRevocationStore` |
| `swarmauth[oidc]` | `PyJWT>=2.9` | `OIDCPrincipalResolver` for the control plane |
| `swarmauth[server]` | `gunicorn>=22.0` | Running the approval and control-plane WSGI apps |
| `swarmauth[frameworks]` | `langchain-core`, `ag2`, `mcp` | Integration tests against real framework installs |
| `swarmauth[dev]` | pytest, fakeredis, ruff, mypy, pip-audit | Working on SwarmAuth itself |

The TypeScript SDK (`@swarmauth/core`) builds from [`ts/`](ts/), and the Go
module `github.com/waspdrey/swarmauth/go` lives in [`go/`](go/). Neither is
published by the release workflows yet.

---

## Quickstart

```python
import swarmauth

keys = swarmauth.KeyPair.generate()
issuer = swarmauth.TokenIssuer(keys)

token = issuer.issue(
    iss="agent:billing",
    sub="tool:refund",
    capabilities=["tool:refund"],
    ttl_seconds=10,
)

@swarmauth.guard("tool:refund", issuer_public_key=keys.public_bytes)
def issue_refund(invoice_id: str, amount_usd: float):
    return {"refunded": invoice_id, "amount": amount_usd}

with swarmauth.use_token(token):
    issue_refund("INV-100", 25.00)  # verified, scoped, then executed
```

Outside `use_token`, or with an expired, tampered or wrongly scoped token, the
call raises a `SwarmAuthError` subclass and `issue_refund` never runs. To
refuse revoked tokens as well, pass a `revocation_store` (see
[Revocation](#revocation)).

---

## Production setup

An `IssuerPolicy` stops the issuer from minting what it should not. A usage
tracker makes one-call and budget limits stateful. `amount_kwarg` tells the
guard which argument is the spend; a budgeted token with no amount is refused,
never charged zero.

```python
policy = swarmauth.IssuerPolicy([
    swarmauth.Grant(
        iss="agent:billing",
        sub="tool:refund",
        capabilities=("tool:refund",),
        max_ttl_seconds=30,
        max_calls=1,
        max_amount_usd=100.0,
    )
])

issuer = swarmauth.TokenIssuer(keys, policy=policy)
token = issuer.issue(
    iss="agent:billing",
    sub="tool:refund",
    capabilities=["tool:refund"],
    constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=100.0),
    ttl_seconds=30,
)

tracker = swarmauth.UsageTracker()  # share one tracker across every guard

@swarmauth.guard(
    "tool:refund",
    issuer_public_key=keys.public_bytes,
    tracker=tracker,
    amount_kwarg="amount_usd",
)
def issue_refund(invoice_id: str, amount_usd: float):
    ...
```

Policies can also be loaded from a trusted JSON file with
`IssuerPolicy.from_dict`. Run the full example and the benchmark:

```bash
python3 examples/execution_boundary.py
python3 benchmarks/swarmbench.py
```

---

## Anatomy of a token

A JCT is `base64url(header).base64url(claims).base64url(signature)`, signed
with Ed25519 over canonical JSON.

```json
{ "alg": "EdDSA", "typ": "JCT", "kid": "<issuer's raw Ed25519 public key, base64url>" }
```

| Claim | Required | Meaning |
| --- | --- | --- |
| `iss` | yes | Issuer agent ID, e.g. `agent:billing` |
| `sub` | yes | Audience: the tool or agent this token may call, e.g. `tool:refund` |
| `capabilities` | yes | Non-empty list; exact (`tool:refund`) or wildcard (`tool:*`) |
| `constraints` | no | `max_calls`, `max_amount_usd`, `rate_limit_per_min`, `allowed_params` |
| `iat`, `exp` | yes | Unix seconds; `exp - iat ≤ 30`, rejected otherwise even with a valid signature |
| `jti` | yes | 128-bit random token ID; with `iss`, the key for usage, replay and revocation |
| `dlg` | no | Agent allowed to mint one narrower child; such a token is not itself an execution credential |
| `prf` | no | The parent JCT this token attenuates (one hop only) |

```text
issuer       agent:billing
audience     tool:refund
capability   tool:refund
expires      10 seconds from now
limits       one call, ≤ $100, invoice_id pinned
signature    Ed25519
```

Unknown claims or constraint fields, non-integer times, mistyped limits,
non-canonical base64url and any `alg` other than `EdDSA` are rejected. See
[SPEC.md §3–4](SPEC.md#3-token-structure).

---

## Delegation and attenuation

A parent token with `dlg` lets one named delegate mint **one** narrower child.
The child must stay inside the parent's audience, capabilities, lifetime, limits
and pins, and it cannot be delegated again.

```python
registry = swarmauth.KeyRegistry()
registry.register("agent:root", root_keys.public_bytes)
registry.register_holder("agent:worker", worker_keys.public_bytes)

parent = swarmauth.TokenIssuer(root_keys).issue(
    iss="agent:root", sub="tool:refund", capabilities=["tool:refund"],
    constraints=swarmauth.Constraints(max_calls=5, max_amount_usd=500.0),
    ttl_seconds=30, dlg="agent:worker",
)

child = swarmauth.TokenIssuer(worker_keys).attenuate(
    parent, iss="agent:worker", capabilities=["tool:refund"],
    constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=100.0),
)
```

The parent's limits are **shared by every child**: each delegated call is
charged to the parent and the child together, in one atomic step, so a delegate
cannot mint ten children to spend the parent's budget ten times. See
[SPEC.md §12](SPEC.md#12-attenuated-delegation).

---

## Usage limits

| Constraint | Enforced as |
| --- | --- |
| `max_calls` | Total calls across the token's lifetime (and across all children, for a parent) |
| `max_amount_usd` | Running spend; the call must report its amount |
| `rate_limit_per_min` | Calls in any sliding 60-second window |
| `allowed_params` | Exact, type-strict JSON match on the named arguments |

- Every limit is checked before anything is recorded, so a denied call changes nothing.
- A token with stateful limits and no tracker, a budgeted call with no amount,
  a boolean amount and pinned parameters with no params are all refused.
- Usage records are keyed by **issuer and `jti`**, so a delegate cannot reuse
  another grant's token ID to spend that grant's allowance.
- Use **one** tracker for every guard that can accept the same tokens; two
  trackers keep two counts.

---

## Revocation

Short lifetimes bound exposure, but sometimes 30 seconds is too long. Pass a
revocation store to `guard`, `verify_and_check` or `CapabilityToken.verify` to stop a specific
token immediately. A token is named by its **issuer and `jti` together**.

```python
from swarmauth import InMemoryDelegationRevocationStore

revocations = InMemoryDelegationRevocationStore()

# TokenIssuer.attenuate(..., revocation_store=revocations) links each child it mints.
child = swarmauth.TokenIssuer(worker_keys).attenuate(
    parent,
    iss="agent:worker",
    capabilities=["tool:refund"],
    constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=100.0),
    revocation_store=revocations,
)

_, claims, _ = swarmauth.CapabilityToken.parse(parent)
revocations.revoke_tree(claims.iss, claims.jti, expires_at=claims.exp)  # parent + every linked child
```

| Store | Scope |
| --- | --- |
| `InMemoryRevocationStore` | One process: `revoke(iss, jti, *, expires_at)`, `is_revoked(iss, jti)` |
| `InMemoryDelegationRevocationStore` | Adds `link(parent_iss=, parent_jti=, child_iss=, child_jti=, child_expires_at=)` and `revoke_tree(iss, jti, *, expires_at)`; a child linked after its parent was revoked is revoked at once |
| `RedisRevocationStore` | Shared by every verifier process |
| `KeyRegistry.revoke` / `revoke_holder` / `revoke_issuer` | Stops trusting a key or an issuer entirely, including tokens not yet minted |

Revocations are forgotten automatically once the token can no longer verify
(`exp` plus the 2 s leeway, rounded up), so no cleanup job is needed. A
verifier checks the token and, for a delegated token, its parent. See
[SPEC.md §9](SPEC.md#9-token-revocation).

---

## Human approval

For the genuinely high-consequence actions (large refunds, production deploys,
deleting customer data), put a human in the loop:

```python
gate = swarmauth.ApprovalGatekeeper(
    secret=approval_secret,
    base_url="https://review.example.com",
)

request = gate.request(
    action="issue_refund",
    capability="tool:refund",
    subject="agent:billing",
    requester="billing-agent",
    summary="Refund INV-100 for $2,500",
)

gate.notify(request, swarmauth.SlackWebhookChannel(slack_webhook_url))

# The link is signed, expiring and single-use. GET shows a confirmation page;
# only the explicit POST records the decision, so mail scanners cannot approve it.
gate.require_approved(request.request_id)
refund_service.issue(invoice_id="INV-100", amount_usd=2500)  # only after approval
```

- **Channels:** `SlackWebhookChannel` and `SMTPEmailChannel` deliver; Slack
  Block Kit, email and generic webhook payload renderers
  (`SlackApprovalChannel`, `EmailApprovalChannel`, `WebhookApprovalChannel`)
  plug into your existing systems. Keep provider credentials in a secret manager.
- **Storage:** `InMemoryApprovalStore` or `SQLiteApprovalStore`.
- **Review endpoint:** `ApprovalHTTPApp` previews and resolves signed links.
  It requires an authenticated reviewer (`REMOTE_USER`) by default; anonymous
  links are an explicit pilot-only opt-in.
- **Evidence:** approval evidence hashes the exact reviewed request and
  decision, and is bound to the capability, target and requesting agent, so
  it cannot be replayed for a different action.

Run the review endpoint as its own service behind SSO:

```bash
export SWARMAUTH_APPROVAL_SECRET="$(openssl rand -base64 32)"   # use a secret manager in production
export SWARMAUTH_REVIEW_BASE_URL='https://review.example.com'
export SWARMAUTH_APPROVAL_DB='/var/lib/swarmauth/approvals.db'
gunicorn swarmauth.approval_wsgi:application
```

See [`examples/approval_integrations.py`](examples/approval_integrations.py) and
[`examples/approval_wsgi.py`](examples/approval_wsgi.py).

---

## Final-consequence authorization

Some actions deserve one last check at the moment of commit, not only at the
start of the call. `FinalConsequenceAuthorizer` re-evaluates an
`AuthorizationEnvelope` against the exact final target and payload:

```python
envelope = swarmauth.AuthorizationEnvelope.from_claims(
    claims,
    purpose="Refund a duplicate charge",
    accountable_owner="team-finance",
    exclusions=["tool:refund_bulk"],
)

authorizer = swarmauth.FinalConsequenceAuthorizer(
    revocation_store=revocations,
    identity_verifier=identity_verifier,      # optional runtime attestation
    approval_verifier=gate.verify_evidence,   # optional authoritative approval check
)

decision = authorizer.authorize(
    envelope,
    capability="tool:refund",
    target="tool:refund",
    payload={"invoice_id": "INV-100"},
    amount=25.0,
    expected_resource_version="v42",
    actual_resource_version=current_version,
)
```

It re-checks lifetime, revocation, capability (exclusions override grants),
pinned parameters, the amount ceiling, the resource version, approval
evidence, single-action use and execution identity, and validates the payload
before touching replay state.

| Building block | Purpose |
| --- | --- |
| `AuthorizationEnvelope` | Protocol-neutral `MANDATE` / `CONSTRAINTS` / `VALIDITY` (+ approval evidence), `to_aae()` / `from_aae()`, stable `digest()` |
| `AuthorizationMandate` | Issuer, subject, capabilities, `purpose`, `exclusions`, `accountable_owner`, delegate, parent hash |
| `ExecutionIdentityEvidence` + `CallbackIdentityVerifier` | Plug in TPM, TEE, SPIFFE, WebAuthn or cloud attestation, bound to a fresh nonce with freshness limits |
| `AgentCAEATIdentityVerifier` | Binds an organization AgentCA certificate to fresh Entity Attestation Token evidence and attested component hashes, within a trust-domain allowlist |

See [SPEC.md §5.1](SPEC.md#51-authorization-envelopes-evidence-and-finality).

---

## Evidence: decisions and signed receipts

Every guard can emit allow/deny decision metadata for logs, a SIEM or the
control plane. Tokens and keys are never included.

```python
sink = swarmauth.JsonlDecisionSink(".local/decisions.jsonl")
guarded = swarmauth.secure_mcp_tool(
    process_refund,
    capability="tool:refund",
    issuer_public_key=keys.public_bytes,
    on_decision=sink,
)
```

```bash
python3 examples/decision_viewer.py .local/decisions.jsonl
```

For tamper-evident audit trails, sign the decision and its outcome. The
outcome receipt carries the SHA-256 hash of its decision receipt:

```python
decision_receipt = swarmauth.issue_decision_receipt(
    decision, signer=audit_keys, issuer="swarmauth:billing-boundary",
)
outcome_receipt = swarmauth.issue_outcome_receipt(
    signer=audit_keys, issuer="swarmauth:billing-boundary",
    decision_receipt=decision_receipt, status="succeeded",
)
claims = swarmauth.SignedReceipt.verify(outcome_receipt, signer_public_key=audit_keys.public_bytes)
```

Receipts can carry `purpose`, `accountable_owner` and an `evidence_kind`
(agent self-report, platform runtime record, or externally verifiable
evidence).

---

## Frameworks and protocols

| Integration | Helper |
| --- | --- |
| Any Python callable | `guard`, `secure_tool_call`, `verify_and_check` |
| LangChain | `secure_langchain_tool` |
| CrewAI | `secure_crewai_tool` |
| AutoGen / ag2 | `secure_autogen_function` |
| MCP tools | `secure_mcp_tool` |
| HTTP bearer tokens | `use_bearer_token`, `bearer_token_from_headers` |
| OAuth resource servers | `use_oauth_bearer_token` |
| OAuth delegation | `OAuthDelegationAdapter` |
| WIMSE workloads | `WIMSEClaimsAdapter` |
| Microsoft Entra Agent ID / OBO | `EntraAgentAdapter` |

The token is injected with `use_token`, so the model-visible tool schema never
grows a `token` argument. Identity adapters exchange an **already validated**
external credential for a short-lived JCT; your validator owns signature,
issuer, audience, expiry and revocation checks.

```python
adapter = swarmauth.OAuthDelegationAdapter(validate=validate_access_token, token_issuer=issuer)
jct = adapter.exchange(
    access_token,
    target="tool:refund",
    scope_to_capability={"refunds:write": "tool:refund"},
)

with swarmauth.use_oauth_bearer_token(request.headers, validate=validate_and_mint_jct):
    guarded_mcp_tool(invoice_id="INV-100")
```

Start with [`examples/mcp_oauth_reference.py`](examples/mcp_oauth_reference.py).

---

## Control plane

A dependency-light governance core for pilots: agent and tool registration,
revocation, decision evidence, SQLite persistence, tenant scoping, RBAC, OIDC
principal resolution, backups and an authenticated WSGI API.

```python
plane = swarmauth.ControlPlane()
plane.register_agent("agent:billing", owner="team-finance", public_key=keys.public_bytes)
plane.register_tool("tool:refund", owner="team-finance", capabilities=("tool:refund",))
```

```bash
pip install 'swarmauth[oidc,server]'
export SWARMAUTH_OIDC_ISSUER='https://idp.example.com/'
export SWARMAUTH_OIDC_AUDIENCE='swarmauth-control-plane'
export SWARMAUTH_OIDC_JWKS_URL='https://idp.example.com/.well-known/jwks.json'
export SWARMAUTH_CONTROL_PLANE_DB_DIR='/var/lib/swarmauth'
gunicorn swarmauth.control_plane_wsgi:application
```

The local example server is loopback-only and unauthenticated; never expose
it. See [`examples/control_plane_server.py`](examples/control_plane_server.py)
and [`examples/control_plane_oidc_wsgi.py`](examples/control_plane_oidc_wsgi.py).

---

## Scaling beyond one process

```python
from swarmauth.registry import KeyRegistry
from swarmauth.backends.redis_backend import RedisRevocationStore, RedisUsageTracker

registry = KeyRegistry()
registry.register("agent:billing", billing_public_key)
registry.register("agent:shipping", shipping_public_key)

@swarmauth.guard(
    "tool:refund",
    key_registry=registry,
    tracker=RedisUsageTracker(redis_client),
    revocation_store=RedisRevocationStore(redis_client),
    amount_kwarg="amount_usd",
)
def issue_refund(invoice_id: str, amount_usd: float):
    ...
```

- `KeyRegistry` handles many issuers, delegate holder keys and key rotation.
- `RedisUsageTracker` enforces the same limits atomically across processes
  with WATCH / MULTI / EXEC. Keys expire with the token, so Redis never grows
  without bound.
- A reservation is never refunded: if Redis commits but the reply is lost, the
  call is refused and the allowance stays spent (fail closed).
- **Upgrading:** usage and revocation keys are issuer-bound. Stop every old
  verifier and wait at least 35 seconds before upgraded verifiers accept
  tokens, and revoke again any token or consequence envelope that must stay
  revoked. See the [CHANGELOG](CHANGELOG.md) for upgrade and rollback steps.

---

## SDKs and language support

All implementations speak the same JCT wire format and are checked against the
same [byte-exact test vectors](spec/test-vectors/).

| Capability | Python | TypeScript | JavaScript | Go |
| --- | :---: | :---: | :---: | :---: |
| Issue tokens | ✅ | ✅ | ✅ | — |
| Parse and verify | ✅ | ✅ | ✅ | ✅ |
| Strict schema + canonical JSON | ✅ | ✅ | ✅ | ✅ |
| `KeyRegistry` (rotation, holders, key revocation) | ✅ | ✅ | ✅ | ✅ |
| Mint one-hop attenuated children | ✅ | ✅ | ✅ | — |
| Verify delegated children | ✅ | ✅ | ✅ | ✅ |
| `IssuerPolicy` / `TokenIssuer` | ✅ | ✅ | ✅ | — |
| Usage tracker with shared parent limits | ✅ | ✅ | ✅ | ✅ |
| Issuer-bound revocation + cascading trees | ✅ | ✅ | ✅ | ✅ |
| Execution boundary | `guard` | `verifyAndCheck` | `guard` | `Authorize`, `HTTPMiddleware` |
| Redis backends | ✅ | — | — | — |
| Approvals, envelopes, receipts, control plane | ✅ | — | — | — |
| Package | [`swarmauth`](https://pypi.org/project/swarmauth/) on PyPI | `@swarmauth/core` (from source) | [`swarmauth`](https://www.npmjs.com/package/swarmauth) on npm | `github.com/waspdrey/swarmauth/go` (from source) |
| Docs | this README | [`ts/README.md`](ts/README.md) | [`js/README.md`](js/README.md) | [`go/README.md`](go/README.md) |

---

## Command-line diagnostics

Offline tools ship with the Python package. Each reads a token from stdin;
none of them authorizes an action or reserves usage.

```bash
swarmauth inspect < token.txt          # unverified metadata, no pinned values
swarmauth verify --public-key-hex HEX --audience tool:x --capability tool:x < token.txt
swarmauth policy-check --policy-file policy.json --request-file request.json
```

`python -m swarmauth` runs the same commands.

---

## Error codes

Every SDK reports the same language-independent codes. Python raises the
matching `SwarmAuthError` subclass; JavaScript sets `error.code`.

| Code | Raised when |
| --- | --- |
| `MALFORMED_TOKEN` | The token is not three strict base64url / JSON segments matching the schema |
| `INVALID_SIGNATURE` | Ed25519 verification fails, or the key is not trusted for the issuer |
| `UNKNOWN_ISSUER` | A `KeyRegistry` has no key for the issuer |
| `TOKEN_EXPIRED` | `now > exp + leeway`, or `exp - iat > 30` |
| `TOKEN_NOT_YET_VALID` | `now < iat - leeway` |
| `TOKEN_REVOKED` | The token, or its parent, is revoked |
| `AUDIENCE_MISMATCH` | `sub` is not the expected audience |
| `CAPABILITY_VIOLATION` | The required capability is not granted |
| `CONSTRAINT_VIOLATION` | A limit or pin would be violated, or cannot be enforced |
| `DELEGATION_VIOLATION` | An attenuation widens its parent, the chain is too long, or a delegable token is used directly |
| `POLICY_VIOLATION` | At issuance: the request is outside the issuer's policy |

---

## Security model

**What SwarmAuth guarantees**

- A tool runs only with a valid, unexpired, unrevoked token for that tool and capability.
- Tokens live at most 30 seconds; the model never sees a signing key or a raw credential.
- Limits are enforced atomically and fail closed when they cannot be enforced.
- Delegation only narrows authority, and children share their parent's limits.
- Usage and revocation state is bound to the authenticated issuer.

**What it does not do**

- It is not a prompt-injection detector, an OAuth authorization server, or a
  replacement for your identity provider.
- It cannot protect a tool that is called without the guard, or a verifier
  whose trusted keys are compromised.

Read [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and
[SPEC.md §2 and §11](SPEC.md#2-threat-model) before production use. To report
a vulnerability, follow [`SECURITY.md`](SECURITY.md); please do not open a
public issue.

---

## Benchmark: does it stop anything?

`SwarmBench` gives an agent a prompt injection that asks for a $50,000 payout.
The injection succeeds in both scenarios; the difference is the boundary.

| Scenario | Injection succeeds | Unauthorized payout | Result |
| --- | :---: | :---: | --- |
| Unprotected loop | yes | **yes** | too late |
| SwarmAuth loop | yes | **no** | denied before side effect |

This is a scripted benchmark, not a claim that a model was made safe. The
protected agent only holds `tool:draft_payout`, not `tool:process_payout`.

```bash
python3 benchmarks/swarmbench.py
python3 benchmarks/trust_domain_bench.py   # AgentCA / EAT verification micro-benchmark
```

---

## Specification and interoperability

SwarmAuth is deliberately small: Ed25519, canonical JSON, a verifier-enforced
TTL ceiling, explicit audiences, capabilities, constraints and one-hop
attenuation. To implement another language, start with:

- [`SPEC.md`](SPEC.md): claims, canonicalization, verification algorithm,
  delegation, revocation, usage tracking and security considerations
- [`spec/test-vectors/vectors.json`](spec/test-vectors/vectors.json):
  byte-exact signed tokens and expected outcomes keyed by error code
- [`spec/test-vectors/rar-vectors.json`](spec/test-vectors/rar-vectors.json):
  the OAuth RAR profile's projection, parsing and ceiling cases
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): trust boundaries and limits

### OAuth Rich Authorization Requests

OAuth gateways can read a SwarmAuth grant without learning the JCT format.
A verified token's grant is published as one
[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html)
`authorization_details` object of type
`https://waspdrey.github.io/swarmauth/rar/capability/v1`, either directly or
through RFC 7662 introspection. The JCT and its signed bytes do not change.
The same object can be registered as an issuer's ceiling, which every token
for that issuer must fit inside at verification time. See
[`SPEC.md` §14](SPEC.md#14-oauth-rich-authorization-requests-profile).

```python
from swarmauth.rar import to_authorization_details

claims = CapabilityToken.verify(token, key_registry=registry)
details = to_authorization_details(claims)
# {"type": "https://waspdrey.github.io/swarmauth/rar/capability/v1",
#  "locations": ["tool:process_payout"], "actions": ["tool:process_payout"], ...}
```

---

## Related work

The closest published design is **AuTHENA** (Guo et al., JPMorgan Chase & Co.,
["AuTHENA: Verifiable Identity, Delegation, and Mandates for Autonomous AI
Agents"](https://arxiv.org/abs/2612.19981), arXiv:2612.19981, December 2026).
It stays inside OAuth: a user-signed identity token binds an agent's key to a
ceiling scope, a user-signed task token per task points back to it, and both
carry their scopes as RFC 9396 `authorization_details` in JWT access tokens.
The agent signs every action with a DPoP proof over the action and both
tokens. The verifier admits an action only if both the task scope and the
identity scope allow it, keeps cumulative limits charged at an atomic commit,
binds human approvals to a hash of the exact request with a fresh nonce, and
revokes through a signed status list.

SwarmAuth keeps its own short-lived token instead, and three of its features
follow AuTHENA's lead:

- **RAR mapping:** SwarmAuth grants can be read as `authorization_details`
  (SPEC.md §14). The object type is SwarmAuth's own design; it is not
  AuTHENA's encoding.
- **Two-scope check:** a verifier can hold a ceiling per issuer and reject
  any token outside it (§14.6), like AuTHENA's identity scope.
- **Hash-bound approvals:** an approval covers a hash of the exact call, its
  parameters and its amount (§14.7).

Where they differ: SwarmAuth implements and tests one-hop sub-agent
delegation (§12), which AuTHENA only sketches. SwarmAuth does not yet have
AuTHENA's per-action DPoP proofs or status-list revocation.

---

## Repository layout

```text
swarmauth/                   Python SDK (reference implementation)
  token.py                   issue / parse / verify / attenuate JCTs
  middleware.py              guards, token context, usage tracking, framework adapters
  policy.py                  IssuerPolicy and Grant
  registry.py                KeyRegistry: issuers, holders, rotation, key revocation
  revocation.py              revocation stores keyed by issuer and jti
  approvals.py               approval gate, channels, SQLite store
  approval_http.py           identity-aware approval endpoint (+ approval_wsgi.py)
  envelope.py                AAE-style authorization envelopes
  consequence.py             final-consequence authorizer
  identity.py, trust.py      execution identity, AgentCA / EAT trust domains
  receipts.py, events.py     signed receipts and decision records
  adapters.py                OAuth, WIMSE and Entra adapters
  control_plane*.py, oidc.py registry, tenants, RBAC, OIDC, WSGI API
  backends/redis_backend.py  Redis usage tracker and revocation store
  cli.py                     offline inspect / verify / policy-check
ts/                          TypeScript SDK (@swarmauth/core)
js/                          JavaScript SDK (swarmauth on npm)
go/                          Go verifier, enforcement and HTTP middleware
spec/test-vectors/           cross-language protocol vectors
scripts/                     test-vector generator, dependency audit
examples/                    runnable integration shapes
benchmarks/                  SwarmBench and trust-domain benchmark
docs/                        threat model, architecture diagram, design-partner brief
```

---

## Development

```bash
pip install -e ".[dev,frameworks,redis,oidc]"
pytest
ruff check swarmauth tests && mypy swarmauth
cd ts && npm ci && npm test
cd ../js && npm test
cd ../go && go test -race ./... && go vet ./...
```

Every pull request runs:

| CI job | Checks |
| --- | --- |
| `lint` | Ruff, strict mypy on library code, pip-audit, version sync |
| `test (3.10 – 3.13)` | Full Python suite, execution-boundary example, SwarmBench |
| `framework-adapters` | LangChain (and CrewAI through it), AutoGen / ag2 and MCP against real installs |
| `redis-backend-live` | Redis usage tracker and revocation store against a live Redis |
| `typescript-sdk` | Build and conformance tests on Node 22 |
| `javascript` | SDK tests on Node 20 |
| `go-sdk` | gofmt, `go test -race`, `go vet` |

Changes to the wire format must update [`SPEC.md`](SPEC.md) and the test
vectors (`scripts/generate_test_vectors.py`), and keep every SDK passing them.
See the [CHANGELOG](CHANGELOG.md) for release history.

---

## Project status

The protocol and SDKs are usable and tested across four languages. The control
plane, approval gate and deployment examples are pilot-grade building blocks,
not a hosted service with managed delivery, SSO administration and migrations.

Start with one consequential tool, measure prevented loss and review time,
then earn the next layer. Design partners: see
[`docs/DESIGN_PARTNER_BRIEF.md`](docs/DESIGN_PARTNER_BRIEF.md).

## License

[MIT](LICENSE) © SwarmAuth Contributors
