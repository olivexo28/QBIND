# QBIND Public DevNet — Blocker Register (Run 402)

> **Safety label:** DevNet · experimental · resettable · no value · no uptime SLA ·
> NOT public-DevNet launch-ready · no M4 Green · no M6 fully-Green · no S5 Green ·
> no S7 Green · **RS1 OPEN / launch-blocking** · no TestNet readiness · no MainNet readiness ·
> **C4/C5 OPEN** · no C4/C5 closure claim.

This is the operator-facing **blocker register** for the QBIND public DevNet
launch decision. It lists every item that still blocks launch, who owns it, the
action required, the evidence needed to clear it, and its current status. It is
the itemized companion to `docs/release/public-devnet/LAUNCH_GO_NO_GO.md` and is
governed by the canonical readiness matrix
`docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md`.

This document is **docs-only**: it deploys nothing, starts no node, opens no
port, adds no CLI flag, changes no runtime behavior, and moves **no** readiness
item Green.

## Launch rule

**No launch until every must-have (M1–M20) is Green, the foundational
runtime-security blocker RS1 is closed with executable evidence that the deployed
consensus path is fail-closed, and a public DevNet launch is explicitly in scope.**
Public DevNet **GO requires all three**: (1) every required M1–M20 item Green;
(2) RS1 closed with executable evidence that the deployed consensus path is
fail-closed; and (3) a public DevNet launch explicitly in scope. If any of these
conditions is unmet — **including RS1, even if every M1–M20 item were Green** —
the decision is **NO-GO** (see `LAUNCH_GO_NO_GO.md` §9).

## Blocker register

| ID | Blocker | Owner | Action required | Evidence needed | Status |
| -- | ------- | ----- | --------------- | --------------- | ------ |
| **RS1** | **Run 417 historically found foundational runtime authentication and authorization fail-open on the then-deployed consensus path** (`AUDIT-COMPLETE / NEGATIVE-FOR-RUNTIME-SECURITY`). At that audit baseline, the `qbind-node` consensus loop (`crates/qbind-node/src/binary_consensus_loop.rs`) emitted **unsigned** proposals/votes with toy suite id `0`, accepted inbound proposals/votes **without** signature, membership, or suite verification, used a **self-declared** `proposer_index`/`validator_index` rather than the authenticated KEMTLS peer, and imported quorum certificates with **empty signer evidence**. At pinned `e0bf9611` production source, startup wires the sender binding gate and selects `ConsensusVerificationPolicy::Required` with `proposal_vote_authority: None`; the missing-authority boundary rejects inbound Proposal/Vote and suppresses outbound Proposal/Vote. Run 421 captured release-binary inbound unavailable-authority refusal; outbound and positive configured-authority release-binary evidence remain **NOT-CAPTURED**. This partial fail-closed refusal does not close RS1. Tracks Run 417 findings **F1–F8**. | Protocol / consensus | Complete and prove the deployed `binary_consensus_loop` path under configured authority (the pinned unavailable-authority refusal alone is insufficient): bind the authenticated KEMTLS peer to an authorized consensus sender (**F6**); sign + verify proposals/votes over domain-separated preimages with a production suite and reject suite `0`/unknown/disabled suites (**F3/F4/F8**); cryptographically verify imported QCs and make timeout/new-view verification mandatory (**F7/F5**); resolve transaction-authentication gaps (**F1/F2**) before transaction ingress is enabled. Do not suppress, weaken, or reclassify F1–F8 without new evidence. | Executable evidence captured on the deployed path (not a test harness) showing that unsigned, mismatched-identity, wrong/unknown-suite, and forged-QC inputs are **rejected with counters**, per `docs/protocol/QBIND_FOUNDATIONAL_RUNTIME_SECURITY_RECONCILIATION.md` and `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_417.md`. F1/F2 must be resolved **before** transaction ingress is enabled; their current lack of ingress is a **reachability mitigation, not cryptographic closure**. | **OPEN / launch-blocking** |
| **M4** | External reachability is PROVEN (Run 416, Route A) but no durable, published live seed yet — no durably operated, externally reachable public DevNet seed/bootnode with a published `devnet-seeds.live.json` exists (the Run 416 seed used temporary, discarded PQC material). | Seed operator | Deploy a durable DevNet seed on a routable public host under strict KEMTLS mutual-auth + PQC static-root with the Run 356 genesis pinned; verify from a genuinely independent off-host vantage; create a new schema-valid `devnet-seeds.live.json` without overwriting the planned candidate or placeholder. Complete `network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md` before an M4 status change. | Timestamped external TCP dial **and** external KEMTLS mutual-auth + static-root handshake from an independent off-host vantage (not same-host / same-NAT / same-VPC / RFC 5737), matching the published `node_id` (demonstrated once in Run 416 against a temporary seed); a **durable** live seed-list entry with non-null `last_reachability_evidence`; live `register-check` accepts and fails closed without evidence. Per `network/SEED_REACHABILITY_EVIDENCE_TEMPLATE.md`. | **Yellow / launch-blocking** |
| **M6** | DevNet seed/operator P2P identity continuity is **M4-gated**: the M4-qualified published live entry will supply M6 admission, but no such durable entry or authenticated pre/post-restart actual-network continuity exists today. Generation + verification and non-mutating `register-check` remain Green-for-scope. Full production operator-root reuse / rotation / revocation is separately C4/C5-deferred. | DevNet seed/operator (P2P identity) + release/evidence custodian (published record) | Use the same M4-qualified published live seed-list entry as M6 admission, with no second admission step. Then capture authenticated actual-network observations before and after a permitted process restart; verify the same published `node_id` / `peer_id` and genesis pin while reusing the same leaf KEM secret, leaf certificate, and public trusted root. See `identity/IDENTITY_CONTINUITY.md`, `identity/ROTATION_REVOCATION_DEFERRAL.md`. | Publish-safe authenticated observations from the actual live network before and after a permitted restart: both observed identities match the same M4-qualified live entry's `node_id` / `peer_id` and genesis pin with the same leaf KEM secret, leaf certificate, and public trusted root. Local certificate verification is only an offline precheck. Missing, mismatched, or changed identity material refuses M6 Green; seed-list admission alone does not prove consensus authority. | **Yellow / Partial** |
| **S5** | Live status / aggregate health view deferred until M4 / a live network — a live status page today would misrepresent a network that is not durably operating. Publish-safe static decision + schema published. | Ops / status | After M4 is Green, deploy a live health view wired to the real network using the frozen schema. See `status/STATUS_PAGE_DECISION.md`. | A live, externally usable status page / health view reflecting a **real** durably operating network (requires M4 Green). | **Yellow** |
| **S7** | Live seed operation deferred until M4 — runbook + M4 Route-A checklist + evidence template published, but operating a real live seed is M4-gated. | Seed operator | Execute the published runbook against real external infrastructure as part of the M4 Route-A run. See `network/SEED_NODE_OPERATIONS.md`. | A real live seed operated + verified externally (the same off-host reachability evidence that gates M4). | **Yellow** |

## C4 / C5 (tracked separately, not launch must-haves)

| ID | Item | Owner | Status | Note |
| -- | ---- | ----- | ------ | ---- |
| **C4** | Authority / trust-anchor closure. | Protocol | **OPEN** | MainNet authority rotation/revocation remains Red; not closed, advanced, or reinterpreted by this run. See `docs/protocol/QBIND_C4_C5_CLOSURE_CRITERIA.md`. |
| **C5** | Governance / lifecycle closure. | Protocol | **OPEN** | Production key rotation/revocation documented as deferred, not delivered. |

**M6 scope and C4/C5.** Full production operator-root reuse, rotation, and
revocation remain C4/C5 OPEN and MainNet-deferred; full C4/C5 closure is not a
DevNet M6 Green prerequisite under the seed/operator P2P identity criterion.
C4/C5 remain separately tracked. No independently applicable RS1 durable
anti-rollback or authority requirement, C4/C5 contradiction obligation, or
selected operating-profile condition is waived. A live seed-list entry does
not establish validator consensus membership or Proposal/Vote signing authority.
Do not attempt durable-root reuse, rotation, or revocation until C4/C5 work is
scoped.

**RS1 vs C4/C5.** RS1 is an **independent, launch-blocking** must-have-class gate
on the **deployed runtime** consensus authentication path; it is listed in the
blocker register above (not in this separately-tracked C4/C5 table). Closing F6
alone does not close F3, F4, F5, F7, F8, RS1, C4, or C5. RS1 remaining OPEN forces
**NO-GO** even if every M1–M20 item is Green. See
`docs/protocol/QBIND_FOUNDATIONAL_RUNTIME_SECURITY_RECONCILIATION.md`.

**F6 remediation status.** F6 (one of RS1's eight findings) is remediated in code
and test (Run 418) and has **partial** standalone-release-binary evidence (Run
419: core Required/static-root loopback KEMTLS path proven via live
`qbind_consensus_binding_total` deltas; unauthenticated-ingress and
outbound-identity vectors partial). This narrows one finding only; **RS1 stays
OPEN / launch-blocking** because F1–F5 and F7–F8 remain unresolved. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_419.md`.

**F3/F4/F8 remediation status.** F3/F4/F8 (three of RS1's eight findings — the
fail-open Proposal/Vote verification-context bypass) are remediated in code and
test (Run 420: typed `ConsensusVerificationPolicy` with `Required` production
default, fail-closed inbound rejection and outbound suppression under unavailable
authority) and have **unavailable-authority** standalone-release-binary evidence
(Run 421: live loopback KEMTLS + `/metrics` proof that the deployed binary rejects
inbound Proposal/Vote fail-closed when `verification_ctx == None`, F6 mismatch
precedes the Run 420 gate, and malformed signatures / wrong suites cannot bypass
the boundary; outbound suppression S7/S8 UNREACHABLE on the standalone binary;
`CONFIGURED_AUTHORITY_RELEASE_BINARY_EVIDENCE=NOT-CAPTURED`). This narrows the
**configured/unavailable-authority path** of three findings only; the standalone
binary still has **no** authoritative consensus signer, so configured-authority
release-binary evidence is absent and **RS1 stays OPEN / launch-blocking** because
F1/F2/F5/F7 remain unresolved and F6 remains partial. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_421.md`. Run 422 additionally activates
**genesis-bound** consensus authority in code and test (opt-in fail-closed flag
`--consensus-authority-from-genesis` + module
`crates/qbind-node/src/genesis_consensus_authority.rs`, deriving the validator
set + per-validator authorized ML-DSA-44 `(suite, public_key)` provider directly
from the boot-verified canonical genesis and feeding the same validated
constructor `main` uses), closing the Runs 031–033 uncommitted-CLI-override gap.
This is **source/test activation only**
(`CONFIGURED_AUTHORITY_RELEASE_BINARY_EVIDENCE=NOT-YET-CAPTURED`; adversarial
release-binary evidence is Run 423) and **RS1 stays OPEN / launch-blocking**. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422.md`. **Run 422 CORRECTIVE
CONTINUATION (supersedes the above):** source review rejected the initial
POSITIVE; corrective verdict
`RESULT=PARTIAL-FOR-DEVNET-CONSENSUS-AUTHORITY-ACTIVATION-CODE-TEST` /
`PRODUCTION_ACTIVATION=UNAVAILABLE-FOR-UNRESOLVED-BOUNDARIES`. Fixed +
behaviorally tested: single-snapshot genesis provenance, engine/verifier
membership consistency (peer-count mismatch rejected, no silent resize), and
LocalMesh flag reject. **Run 422 D4/D5 SUCCESSOR (code/test):** two of the four
UNRESOLVED blockers are now closed on the code+test axis —
`RESULT=POSITIVE-FOR-CONSENSUS-SECURITY-PREFLIGHT-AND-CONTEXT-SEPARATION-CODE-TEST`.
**D4** proves the fatal consensus-security preflight
(`run_p2p_consensus_security_preflight`) runs BEFORE `P2pNodeBuilder::build`,
peer dialing, and consensus-task startup, with the explicit metrics exception
(the optional loopback `/metrics` HTTP task is spawned earlier in `main` and is
out of scope; the genesis-refusal guard sits after that spawn but before the
per-mode dispatch). **D5** proves message-family authority separation: a valid
`TimeoutVerificationContext` never establishes `ProposalVoteAuthority`; under
`Required` with absent Proposal/Vote authority, inbound Proposal/Vote are
rejected fail-closed and outbound Proposal/Vote are suppressed (bounded process
tests + combined-context, late-peer re-emission, and active-restore-mode unit
tests). Legacy Timeout/NewView policy is PRESERVED (existing run030 crypto
coverage); the legacy `--validator-consensus-key` CLI route no longer
establishes Proposal/Vote authority; genesis activation stays DISABLED.
**Run 422 D6 SUCCESSOR (code/test):** **D6** signed-domain replay isolation is
now closed on the code+test axis —
`RESULT=POSITIVE-FOR-PROPOSAL-VOTE-DOMAIN-ISOLATION-CODE-TEST`. An explicitly
versioned Proposal/Vote signing domain (`QBIND:PVDOMAIN:v2`) binds the full
64-bit runtime ChainId, the accepted genesis identity, and the consensus
authority commitment into the signed preimage, so a signature for one domain
does not authenticate the same message under another domain even with an
unchanged key/index/payload/wire chain_id (real ML-DSA-44 matrix A–K + golden
vectors; real-handler accept/reject with the F6 gate + `Required` policy). Wire
bytes are unchanged and v1 preimage bytes are byte-identical; v1↔v2 cross-format
verification is mutually rejected. Activation stays DISABLED: production
`proposal_vote_authority` remains `None`, no CLI/env/override was added, and the
runtime-ChainId→wire-chain_id mapping is UNRESOLVED (the explicit
`expected_wire_chain_id` is supplied only from trusted fixtures/config).
**D7** genesis-static/epoch-restore authority lifetime is **PARTIAL** on the CODE +
TEST axis (`D7_STATUS=PARTIAL-CODE-TEST / PRODUCTION-LIFECYCLE-UNAVAILABLE`; the
earlier POSITIVE/closed label is WITHDRAWN and `DURABLE_ANTI_ROLLBACK=NOT-ESTABLISHED`).
This pass tightens only the section-2 trust boundary — a private,
construction-enforced `authorized_epoch` and an explicit `LocalAuthorizationState`
whose unavailable cases `authorize_current_state` rejects (epoch 0 never inferred
from missing/uncommitted state); the 14 tests remain limited configuration/snapshot
tests and `authorize_configuration` is an identity-equality guard. Live
Proposal/Vote freshness enforcement, concurrent invalidation, recovery matrices and
durable anti-rollback are NOT delivered. Activation stays
DISABLED and the release binary still refuses `--consensus-authority-from-genesis`
with exit 1). Downstream engine/QC still
reconstruct the legacy preimage (v2 boundary success is not QC/engine
validation); configured-authority release-binary adversarial evidence remains
**NOT captured**
(`CONFIGURED_AUTHORITY_RELEASE_BINARY_EVIDENCE=NOT-YET-CAPTURED`). See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D4_D5.md` and
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D6.md`. **F3/F4/F8 are PARTIAL,
not code/test-positive; RS1/C4/C5 stay OPEN.** Run 423 not started.

## TestNet / MainNet

TestNet and MainNet remain **untouched**; readiness items N1–N7 remain **Red**.
`identity generate` refuses `mainnet` / `testnet`. **No TestNet readiness and no
MainNet readiness is claimed.**

## Cross-references

- `docs/release/public-devnet/ARTIFACT_INDEX.md` — release-package navigation index.
- `docs/release/public-devnet/OPERATOR_VERIFICATION_MAP.md` — read orders + verification map + stop rule.
- `docs/release/public-devnet/LAUNCH_GO_NO_GO.md` — launch decision gate.
- `docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md` — canonical readiness matrix.
- `docs/release/public-devnet/network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md` — M4 Green checklist.
- `docs/release/public-devnet/network/SEED_REACHABILITY_EVIDENCE_TEMPLATE.md` — reachability evidence format.
- `docs/release/public-devnet/network/SEED_NODE_OPERATIONS.md` — seed-node operations runbook (S7).
- `docs/release/public-devnet/identity/IDENTITY_CONTINUITY.md` — operator identity continuity (M6).
- `docs/release/public-devnet/identity/ROTATION_REVOCATION_DEFERRAL.md` — rotation/revocation deferral (M6).
- `docs/release/public-devnet/status/STATUS_PAGE_DECISION.md` — status-page decision (S5).
- `docs/protocol/QBIND_C4_C5_CLOSURE_CRITERIA.md` — C4/C5 closure criteria.
- `docs/protocol/QBIND_FOUNDATIONAL_RUNTIME_SECURITY_RECONCILIATION.md` — RS1 foundational runtime-security reconciliation.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_417.md` — Run 417 audit evidence (RS1 findings F1–F8).
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_419.md` — Run 419 partial release-binary evidence for finding F6.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_420.md` — Run 420 code/test fail-closed Proposal/Vote verification boundary (findings F3/F4/F8).
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_421.md` — Run 421 unavailable-authority fail-closed release-binary evidence for findings F3/F4/F8.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422.md` — Run 422 genesis-bound consensus authority activation (code/test) for findings F3/F4/F8.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D4_D5.md` — Run 422 D4/D5 successor: pre-P2P/consensus preflight (D4) and message-family authority separation (D5) code/test-positive; D6/D7 unresolved.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D6.md` — Run 422 D6 successor: versioned Proposal/Vote signing-domain isolation (v2) code/test-positive; activation DISABLED; D7 unresolved.
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md` — Run 422 D7 successor: genesis-static / epoch-restore authority-lifetime guard code/test **PARTIAL** (POSITIVE closure withdrawn; DURABLE_ANTI_ROLLBACK=NOT-ESTABLISHED); activation DISABLED; RS1/C4/C5 stay OPEN.
- `docs/whitepaper/contradiction.md` — contradiction ledger.

## Audit-remediation coordination (A49.1 / internal v1.138)

The [audit-remediation plan](../../security/QBIND_AUDIT_REMEDIATION_PLAN.md)
coordinates finding/obligation ownership, dependencies and scoped evidence;
it does not replace this register, the readiness criteria or the launch decision.
Confirmed independent defects may proceed without waiting for unrelated audit
questions; authority, B/U, recovery and transition work requires its relevant
settled security requirements. Future binary/process/crash/recovery/multi-node
evidence needs a separately scoped test plan. No finding is fixed by planning.
RUN 422 scoped acceptances and unresolved requirements remain unchanged:
implementation prerequisites NOT SATISFIED, activation DISABLED, public DevNet
NO-GO, RS1 launch-blocking and C4/C5 OPEN. No deployment is authorized.