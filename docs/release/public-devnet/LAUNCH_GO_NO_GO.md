# QBIND Public DevNet — Launch Go / No-Go Gate (Run 402)

> **Safety label:** DevNet · experimental · resettable · no value · no uptime SLA ·
> NOT public-DevNet launch-ready · no M4 Green · no M6 fully-Green · no S5 Green ·
> no S7 Green · **RS1 OPEN / launch-blocking** · no TestNet readiness · no MainNet readiness ·
> **C4/C5 OPEN** · no C4/C5 closure claim.

This document is the single operator-facing **launch decision gate** for the QBIND
public DevNet. It exists so the current non-launch posture is **impossible to
misread**: it summarizes what is already Green, what still blocks launch, the
exact evidence required to clear each blocker, and why TestNet/MainNet and
C4/C5 are untouched. It is **docs-only**: publishing it deploys nothing, starts
no node, opens no port, adds no CLI flag, changes no runtime behavior, and moves
**no** readiness item Green.

Companion documents:

- `docs/release/public-devnet/ARTIFACT_INDEX.md` — the release-package navigation
  index (every artifact: path / purpose / readiness item / verify / status).
- `docs/release/public-devnet/OPERATOR_VERIFICATION_MAP.md` — recommended read
  orders + the exact verification map + the launch stop rule.
- `docs/release/public-devnet/BLOCKER_REGISTER.md` — the itemized blocker register
  (owner / action / evidence-needed / status).
- `docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md` — the canonical
  readiness matrix and gap analysis (source of truth for item status).
- `docs/release/public-devnet/network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md` — the
  exact steps that must pass before **M4** can move Green.
- `docs/release/public-devnet/network/SEED_REACHABILITY_EVIDENCE_TEMPLATE.md` —
  the reachability evidence format a live seed must carry.
- `docs/release/public-devnet/network/SEED_NODE_OPERATIONS.md` — the seed-node
  operations runbook (S7).
- `docs/release/public-devnet/identity/IDENTITY_CONTINUITY.md` and
  `docs/release/public-devnet/identity/ROTATION_REVOCATION_DEFERRAL.md` — the
  operator identity continuity + rotation/revocation deferral guidance (M6).
- `docs/release/public-devnet/status/STATUS_PAGE_DECISION.md` — the status-page
  decision (S5).
- `docs/protocol/QBIND_C4_C5_CLOSURE_CRITERIA.md` — the C4/C5 closure criteria.
- `docs/protocol/QBIND_FOUNDATIONAL_RUNTIME_SECURITY_RECONCILIATION.md` — the RS1
  foundational runtime-security reconciliation (deployed-path consensus auth).
- `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_417.md` — Run 417 audit evidence (RS1 F1–F8).
- `docs/whitepaper/contradiction.md` — the contradiction ledger.

## 1. Current decision

**NO-GO. Public DevNet is NOT launch-ready.**

At least one launch-blocking must-have (**M4**) is Yellow, a second must-have
(**M6**) is Yellow / Partial, and the foundational runtime-security blocker
(**RS1**) is **OPEN / launch-blocking**. Per the go/no-go rule in §9, launch
requires **every** must-have Green, **RS1 closed** with executable fail-closed
evidence on the deployed consensus path, **and** launch explicitly in scope. None
of these conditions holds today, so the decision is **NO-GO**. RS1 remaining OPEN
forces NO-GO **even if every M1–M20 item were Green**.

## 2. Green items summary

The following are Green or Green-for-scope as recorded in the readiness matrix
(canonical status after Run 401; see `QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md`):

- **Must-haves Green:** **M1–M3, M5, M7–M20.** This covers genesis /
  network-parameter artifacts (M1/M19/M20), release-binary provenance +
  reproducibility (M2/M3), operator onboarding (M5/M17/M18), security /
  key-management / PQC trust-bootstrap (M7/M8/M9), P2P port posture + peer
  admission (M10/M11), abuse/DoS controls (M12, Green-for-scope), and
  observability / ops / reset-policy / incident-response (M13–M16).
- **Should-haves Green:** **S1–S4, S6.**

These items are **documented and verified for DevNet scope**. Green here does not
imply a live, externally reachable public network — that is exactly what the
blocking items below still gate.

## 3. Blocking items summary

- **RS1 — foundational runtime authentication and authorization — OPEN /
  launch-blocking.** The Run 417 audit (`AUDIT-COMPLETE /
  NEGATIVE-FOR-RUNTIME-SECURITY`) documented the then-deployed `qbind-node`
  consensus path (`crates/qbind-node/src/binary_consensus_loop.rs`) as
  **fail-open**: it emitted proposals/votes **unsigned** with toy suite id `0`,
  accepted inbound proposals/votes **without** signature, membership, or suite
  verification, used a **self-declared** consensus sender index instead of the
  authenticated KEMTLS peer, and imported quorum certificates with **empty
  signer evidence**. Those are historical Run 417 findings. At the pinned
  `e0bf9611` production source, startup wires the sender binding gate and
  selects `ConsensusVerificationPolicy::Required` with
  `proposal_vote_authority: None`; absent canonical Proposal/Vote authority,
  inbound Proposal/Vote are rejected and outbound Proposal/Vote are suppressed.
  Run 421 captured release-binary inbound unavailable-authority refusal; live
  outbound suppression and positive configured-authority release-binary
  signing/verification evidence remain **NOT-CAPTURED**. This partial
  fail-closed refusal can lose liveness and does **not** close RS1. RS1 tracks
  findings **F1–F8** and closes only with executable deployed-path evidence
  satisfying the remaining duties (§9 and
  `docs/protocol/QBIND_FOUNDATIONAL_RUNTIME_SECURITY_RECONCILIATION.md`).
- **M4 — seed/bootnode reachability — Yellow / launch-blocking.** External TCP and
  KEMTLS mutual-auth static-root reachability was **proven once** by Run 416
  (operator-attested Route A evidence) against a **temporary seed identity that was
  discarded**; that run did **not** establish a durable operator-controlled seed
  identity, genesis pinning was not evidenced, and `devnet-seeds.live.json` remains
  **absent**. No durable, published, externally reachable public DevNet seed exists.
  The durable published-seed gap remains a launch blocker.
- **M6 — DevNet seed/operator P2P identity continuity — Yellow / Partial.**
  Generation + verification and non-mutating `register-check` are
  Green-for-scope. The M4-qualified published live entry would supply M6's
  admission prerequisite when M4 becomes Green; that entry is absent today.
  Publish-safe authenticated actual-network observations before and after a
  permitted restart matching its `node_id`, `peer_id`, and genesis pin with the
  same leaf KEM secret, leaf certificate, and public trusted root are also
  absent. Full operator-root reuse / rotation / revocation remains separately
  C4/C5-deferred, not an M6 Green condition.
- **S5 — status page — Yellow.** A publish-safe static decision + schema is
  published; a **live** status / health view is deferred until M4 / a live network.
- **S7 — seed-node runbook — Yellow.** The runbook + M4 Route-A checklist +
  evidence template are published; **operating a live seed** is M4-gated.

## 4. Exact M4 Green prerequisites

M4 moves Yellow → Green **only when every** item below passes **together in one
run**, with publish-safe evidence, per
`docs/release/public-devnet/network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md`:

1. A durable DevNet **seed identity** generated via `qbind-node identity generate
   devnet seed <out>` (leaf KEM secret `0600` and private; root signing material
   offline; only public `node_id` / `peer_id` / leaf cert published), passing a
   non-mutating `register-check --role seed`.
2. A **real routable public endpoint**: seed bound `--p2p-listen-addr 0.0.0.0:<port>`
   with `--p2p-advertised-addr <public-host>:<port>` on a routable host (not RFC
   1918 / RFC 5737 / loopback); only the P2P port exposed inbound.
3. **Strict KEMTLS / static-root** posture: `--p2p-mutual-auth required`,
   `--p2p-pqc-root-mode pqc-static-root`, `--p2p-trusted-root <published-root>`,
   `--p2p-leaf-cert` + `--p2p-leaf-cert-key`, and genesis pinned via
   `--expect-genesis-hash <run356-hash>`; node starts, binds, and logs its `NodeId`.
4. A **genuinely independent off-host vantage point** (outside the seed host and
   its NAT; not same-host / same-NAT / same-VPC / private-VPN; not RFC 5737).
5. **External TCP evidence**: a timestamped (UTC) successful external TCP dial to
   `<public-host>:<port>` from the independent vantage, with an independence
   statement.
6. **External KEMTLS evidence**: a timestamped external KEMTLS mutual-auth + PQC
   static-root handshake from the independent vantage; the observed remote `NodeId`
   matches the published seed entry.
7. **Seed-list promotion**: a **new** `devnet-seeds.live.json` with a `status:
   "live"` entry, a **non-null** `last_reachability_evidence` referencing the
   completed record, real `p2p_host` / `p2p_multiaddr` / `operator`, schema-valid
   against `devnet-seed-list.schema.json`, and genesis fields matching the Run 356
   package.
8. **Live register-check acceptance**: `register-check ... --status live
   --reachability-evidence <record>` **accepts**, and the same command **without**
   `--reachability-evidence` **fails closed**.
9. No private key / KEM secret / signing secret / token / raw log / raw metrics /
   data dir / private endpoint / absolute build path committed; no other readiness
   item silently flipped Green.

Run 416 already produced operator-attested external TCP + KEMTLS mutual-auth
static-root reachability evidence against a **temporary, discarded** seed identity;
until a **durable** operator-controlled seed identity is provisioned, genesis
pinning is evidenced, and a schema-valid `devnet-seeds.live.json` is published,
**M4 stays Yellow**.

## 5. Exact M6 Green prerequisites

M6 moves Yellow / Partial → Green only after M4 is Green. The **same
M4-qualified published live entry** created under the full Route A checklist
(§§1–9: identity-bound off-host evidence, schema-valid live publication, and
live `register-check` acceptance) supplies M6's live-admission prerequisite.
There is **no second admission step** after M4. M6 separately requires
publish-safe authenticated observations from the **actual live public DevNet**
before and after a permitted process restart:

1. **M4-supplied admission.** The durable operator-controlled seed's published
   live entry records its `node_id`, `peer_id`, and genesis pin. A preflight
   candidate or temporary Run 416 seed does not satisfy this prerequisite.
2. **Permitted-restart continuity.** Authenticated actual-network observations
   before and after the restart both match that same live entry's `node_id`,
   `peer_id`, and genesis pin while the same leaf KEM secret, leaf certificate,
   and public trusted root are reused. Missing, mismatched, or changed
   material refuses M6 Green. Local `identity verify` and genesis-pin checks
   are offline prechecks; they do not show that the restarted seed authenticated
   on the network.

Generation, offline verification, CLI guidance, and non-mutating
`register-check` are component history already Green-for-scope, not the missing
restart proof. The live entry establishes network P2P identity only: it does
not establish validator consensus membership, current Proposal/Vote signing
authority, freshness, signing-history continuity, or activation. These remain
independently gated by RS1 and any selected operating profile. Full production
operator-root reuse, rotation, and revocation remain C4/C5 OPEN and
MainNet-deferred for this M6 criterion (see `IDENTITY_CONTINUITY.md` and
`ROTATION_REVOCATION_DEFERRAL.md`); their full closure is not an M6 Green
prerequisite. Today, `identity generate` mints a fresh in-memory-only root
signing key per run; durable-root reuse, rotation, and revocation are not
implemented. No independently applicable RS1 or C4/C5 obligation is waived.
The M4-qualified live entry and authenticated restart evidence are absent, so
M6 remains Yellow / Partial.

## 6. Why S5 / S7 remain M4-gated

- **S5 (status page).** A live status / aggregate health view that claimed to
  reflect public DevNet health today would be **misleading**: Run 416 proved
  one-time external TCP and KEMTLS reachability for temporary, discarded seed
  material, but there is no durable, published and operated live seed or
  identity-bound evidence of ongoing network health. Run 395 published a
  publish-safe **static** decision + schema and **explicitly deferred** the
  live view until M4 is Green (`STATUS_PAGE_DECISION.md`). S5 stays Yellow.
- **S7 (seed-node runbook).** The seed-node operations runbook, the M4 Route-A
  deployment checklist, and the reachability evidence template are published
  and verified, but **operating a real live seed** — the thing that would make
  S7 Green — requires a durable seed and the complete nine-item M4 proof in
  §4 together in one run. Run 416's one-time proof using discarded material
  does not satisfy that durable-seed composite. S7 stays Yellow.

Both are downstream of M4: they cannot honestly move Green before a live,
externally reachable network exists.

## 7. C4 / C5 statement

**C4 remains OPEN. C5 remains OPEN.** MainNet authority rotation / revocation
remains **Red**. Nothing in this run — or in the M6 continuity documentation it
references — closes, advances, or reinterprets C4 or C5. Production key rotation
and revocation are documented as **deferred**, not delivered
(`ROTATION_REVOCATION_DEFERRAL.md`, `QBIND_C4_C5_CLOSURE_CRITERIA.md`). No C4/C5
closure is claimed.

## 7a. RS1 statement — foundational runtime authentication and authorization

**RS1 remains OPEN / launch-blocking.** The Run 417 audit verdict
(`AUDIT-COMPLETE / NEGATIVE-FOR-RUNTIME-SECURITY`) documented the then-deployed
`qbind-node` consensus path as fail-open (see §3). At the pinned `e0bf9611`
production source, `ConsensusVerificationPolicy::Required` with
`proposal_vote_authority: None` rejects inbound Proposal/Vote and suppresses
outbound Proposal/Vote when canonical authority is absent. Run 421 captured
release-binary inbound unavailable-authority rejection with counters, but its
outbound scenarios were unreachable; positive configured-authority
release-binary signing/verification evidence remains **NOT-CAPTURED**. This
partial fail-closed refusal is not operational authority, liveness, or RS1
closure. RS1 is an **independent** launch gate outside M1–M20 and separate from
C4/C5. RS1 closes **only** with executable deployed-path evidence (not merely a
test harness) for unsigned, mismatched-identity, wrong/unknown-suite, and
forged-QC refusals **with counters**, plus the remaining configured-authority
signing, verification, and sender-binding duties in the RS1 reconciliation.
RS1 tracks:

- **F6** — bind the authenticated KEMTLS peer/session to an authorized consensus
  sender (transport-level accountability). Deriving the remote `NodeId` from the
  authenticated KEMTLS session and resolving it through an authoritative,
  unambiguous `NodeId → ValidatorId` mapping (unknown, duplicate, ambiguous, or
  mismatched identities fail closed) is required. **F6 alone does not close F3, F4,
  F5, F7, F8, RS1, C4, or C5.**
- **F3 / F4** — proposal/vote emission and inbound acceptance must be signed and
  verified over domain-separated preimages; proposal, vote, timeout, new-view, and
  QC signatures remain **independently necessary** for message-level cryptographic
  authorship.
- **F5** — timeout / new-view verification must be mandatory (High, reachable).
- **F7** — imported quorum certificates must carry verified signer evidence
  (Critical, reachable).
- **F8** — the toy/default consensus suite `0` must be rejected on the deployed
  path (High, reachable).
- **F1 / F2** — transaction-authentication gaps remain tracked and **must be
  resolved before transaction ingress is enabled**; their current lack of ingress
  is a **reachability mitigation, not cryptographic closure**.

This wording correction dates the Run 417 fail-open finding and acknowledges
later partial fail-closed source/evidence. It does **not** resolve F1–F8,
establish configured production authority, or change RS1 OPEN / Public DevNet
NO-GO.

## 8. TestNet / MainNet non-claim statement

TestNet and MainNet remain **untouched**. TestNet/MainNet readiness items
(N1–N7) remain **Red**. `identity generate` refuses `mainnet` / `testnet`, and no
TestNet or MainNet identity, custody, genesis, or deployment artifact is created
or implied. **No TestNet readiness and no MainNet readiness is claimed** anywhere
in this gate.

## 9. Final go / no-go rule

> **GO only if** every must-have (**M1–M20**) is **Green**, the foundational
> runtime-security blocker **RS1 is closed** with executable evidence that the
> deployed consensus path is fail-closed, **and** a public DevNet launch is
> **explicitly in scope** for the run making the decision.
>
> **Otherwise: NO-GO.** In particular, RS1 remaining OPEN forces NO-GO **even if
> every M1–M20 item is Green.**

Because **M4** is Yellow, **M6** is Yellow / Partial, **RS1** is OPEN /
launch-blocking, and because launch is **not** in scope for this run (docs +
verification harness only), the current decision is **NO-GO — public DevNet is NOT
launch-ready.** This run adds clarity only; it moves no item Green and it does not
launch anything.