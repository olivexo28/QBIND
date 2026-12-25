# QBIND Public DevNet — Seed / Bootnode List (Run 357)

> **Safety label (applies to every file in this directory):**
> **experimental · resettable · no value · no MainNet readiness claim · no C4/C5 closure claim.**
>
> This is a **DevNet-only**, **docs / artifact / verification-only** package. It deploys **no** seed
> node, bootnode, faucet, RPC gateway, explorer, or status page, and adds **no** CLI flag. The seed
> list published here is a **placeholder**: it contains **no live seeds** and **no externally
> reachable infrastructure**. Public DevNet is **NOT launch-ready** (see §6).

This directory publishes the canonical **public DevNet seed/bootnode list format** (a JSON Schema)
and a **placeholder** DevNet seed-list artifact, produced under Run 357. It is the operator-facing
structure required for future seed publication. It **does not** claim must-have **M4** (seed/bootnode
list for public join) is Green.

## Package contents

| File | Purpose |
|------|---------|
| `README.md` | This document. |
| `devnet-seed-list.schema.json` | Canonical JSON Schema (draft-07) for a DevNet seed/bootnode list. |
| `devnet-seeds.placeholder.json` | Placeholder DevNet seed list (non-live, documentation-example values only). |
| `VERIFY.md` | Exact operator verification commands and expected outputs. |
| `SEED_NODE_OPERATIONS.md` | **Run 392** seed-node operations runbook (DevNet-only): operator role, durable identity custody, strict KEMTLS static-root startup, firewall/NAT, loopback-only metrics, operational checks, failure handling, and seed retirement. Docs-only — no live seed. |
| `M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md` | **Run 392** exact Route-A deployment checklist that a real operator must complete (real public endpoint + independent off-host external TCP/KEMTLS evidence + `devnet-seeds.live.json` promotion + `register-check --status live`) before **M4** can move Green. Publishing it does **not** move M4 Green. |
| `SEED_REACHABILITY_EVIDENCE_TEMPLATE.md` | **Run 392** canonical reachability evidence record format (run id, UTC, seed/node/peer id, genesis, binary SHA/BuildID/toolchain, public host/port, vantage independence, TCP/KEMTLS results, observed identity, redaction, and `external_tcp_reachability`/`external_kemtls_reachability`/`live_reachability_claim`/`m4_green_claim`/`c4_c5_closure_claim` conclusions). |
| `devnet-seeds.live-candidate.json` | Preflight live-seed **candidate** (schema-valid, single entry `status: planned` with a real Run-375-path public `node_id`/`peer_id` and a non-routable RFC 5737 host). **NOT a live seed** — external reachability was proven only by **Run 416** using a **separate, temporary, discarded** evidence identity (not this candidate), and **no durable published live seed** exists, so this candidate stays `status: planned` with `last_reachability_evidence: null`. |
| `reachability/RUN_377_qbind-devnet-seed-1.md` | **Run 377** reachability evidence record (loopback/same-host only; external reachability NOT proven; M4 stays Yellow). |
| `reachability/RUN_378_qbind-devnet-seed-1.md` | **Run 378** external-reachability attempt record (Route C — no external ingress / no independent external vantage point available; external reachability NOT proven; M4 stays Yellow; Route A infrastructure prerequisites documented). |
| `reachability/RUN_388_qbind-devnet-seed-1.md` | **Run 388** external-reachability execution record (Route C — same finding as Run 378; no external ingress / no independent off-host vantage point; external reachability NOT proven; M4 stays Yellow; Route A infrastructure prerequisites documented). |
| `reachability/RUN_391_qbind-devnet-seed-1.md` | **Run 391** external-reachability execution record (Route C — same finding as Run 378/388; no external ingress / no independent off-host vantage point; external reachability NOT proven; M4 stays Yellow; Route A infrastructure prerequisites documented). |
| `reachability/RUN_393_qbind-devnet-seed-1.md` | **Run 393** real-external-reachability execution record (Route C — same finding as Run 378/388/391; no external ingress / no independent off-host vantage point; external TCP + KEMTLS reachability NOT proven; no `devnet-seeds.live.json`; M4 stays Yellow; Route A infrastructure prerequisites documented). |
| `reachability/RUN_416_qbind-devnet-seed-1.md` | **Run 416** real-external-reachability execution record (Route A — **POSITIVE**: external TCP **and** KEMTLS mutual-auth static-root reachability **proven** from an independent off-host vantage to a real public seed `188.166.227.87:30333`, using a **temporary, discarded** DevNet evidence identity). Clears M4's external-reachability half; **M4 stays Yellow / launch-blocking** — no durable operator identity and no published `devnet-seeds.live.json`. |

This is the canonical location for the public DevNet seed/bootnode list. It sits alongside the
Run 356 genesis package (`docs/release/public-devnet/genesis/`) under the shared
`docs/release/public-devnet/` tree; no better pre-existing canonical location existed, so the new
`network/` subdirectory was created.

## 1. What the seed list is

The seed list is a **machine-readable, operator-facing catalogue** of the seed/bootnode entries an
external node would use to join the public DevNet. Its shape is fixed by
`devnet-seed-list.schema.json`, which pins, at minimum:

- top-level identity: `schema_version`, `network_name`, `environment`, `runtime_chain_id`,
  `genesis_hash`, `genesis_file_sha256`;
- a mandatory `safety_label` and an explicit `placeholder_statement`;
- a `seed_nodes` array; each entry carries `node_id`, `peer_id`, `validator_address`, `p2p_host`,
  `p2p_port`, `p2p_multiaddr`, `transport_security_mode`, `pqc_suite`, `trust_bundle_required`,
  `expected_genesis_hash`, `operator`, `status` (`placeholder` | `planned` | `live` | `retired`),
  `last_reachability_evidence`, and `notes`.

The schema enforces that a `live` entry **must** carry `last_reachability_evidence`, and that a
`placeholder` / `planned` / `retired` entry **must not** (its `last_reachability_evidence` must be
`null`). This makes it structurally impossible to mark a non-live entry as if it were reachable.

## 2. What the seed list is NOT

- It is **not** a live seed list. The committed `devnet-seeds.placeholder.json` contains **no** live
  seeds; its single entry uses `status: "placeholder"` with a non-routable **RFC 5737 TEST-NET-1**
  host (`192.0.2.1`) that is **not externally reachable**.
- It is **not** a public DevNet launch claim, a public TestNet readiness claim, or a MainNet
  readiness claim.
- It contains **no** private keys, mnemonics, seed phrases, tokens, credentials, private IPs
  intended to remain private, production hostnames, or real operator secrets.
- It does **not** close C4 or C5, and does **not** mark M4 Green.

## 3. Relationship to the Run 356 genesis package

The seed list is pinned to the Run 356 canonical genesis package
(`docs/release/public-devnet/genesis/`):

- `genesis_hash` = `0x48b3a862befe50e31bad5e1e11ba1ad282dc65723b1989e9ce2091b4af18145f` — the
  canonical Run 101 genesis hash published in Run 356.
- `genesis_file_sha256` = `d1db07febcf76267f9d3e277a0ff99d06bbe5dffd59d0607799521562ec5c86c` — the
  file-byte SHA-256 of `devnet-genesis.json` published in Run 356.
- Each seed entry's `expected_genesis_hash` must equal the top-level `genesis_hash`, so a joining
  operator can confirm every seed expects the same genesis they pinned.

`VERIFY.md` records the exact commands that cross-check both values against the Run 356 artifacts.

## 4. How an operator will use a future live seed list

When a future run publishes a **live** seed list (real, externally reachable seeds + reachability
evidence), an operator will:

1. Fetch the seed list and confirm `genesis_hash` / `genesis_file_sha256` match the genesis they
   intend to run (see the Run 356 genesis `VERIFY.md`).
2. Select `status: "live"` entries.
3. Start `qbind-node` against those seeds using the **pre-existing** P2P flags (§5), pinning the
   genesis hash with the pre-existing `--expect-genesis-hash`.

The placeholder entry documents this shape but must **not** be dialed — its host is a documentation
address and is not reachable.

## 5. Which existing CLI flags are expected to be used

All flags below are **pre-existing**; Run 357 adds **no** new CLI flag and changes **no** P2P wire
format, peer-admission logic, or default network behaviour.

- `--enable-p2p` — enable P2P networking (defaults to `false`; DevNet freeze preserved).
- `--p2p-listen-addr` — local P2P listen `host:port`.
- `--p2p-advertised-addr` — advertised `host:port` (NAT / load-balancer).
- `--p2p-peer` — static peer, repeatable; accepts `host:port` (or `vid@host:port`). A future live
  seed's `p2p_multiaddr` is intended to be passed here.
- `--p2p-mutual-auth` — KEMTLS mutual-auth mode (`required` | `optional` | `disabled`); maps to a
  seed entry's `transport_security_mode`.
- `--p2p-trust-bundle` (+ `--p2p-trust-bundle-signing-key`) — signed PQC trust bundle; maps to a
  seed entry's `trust_bundle_required`.
- `--expect-genesis-hash` — pin the canonical genesis hash (maps to `expected_genesis_hash`).

These map onto the seed-list fields so the document stays consistent with the actual join surface
without inventing new flags.

## 6. Why public DevNet is still NOT launch-ready

Publishing a seed-list **format** and a **placeholder** artifact does not make the network durably
joinable. Run 416 proved external TCP and KEMTLS reachability for a temporary, discarded seed
identity; no durable operator-controlled live seed is published in the schema-valid seed list with
evidence bound to it. Must-have **M4** therefore remains **Yellow / launch-blocking**.
**M3** (release-binary reproducibility / BuildID) is **Green for its Run 359 same-host scope**;
that does not satisfy M4. See `docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md`.
Because M4 is not Green, public DevNet is **not** launch-ready.

## 7. What evidence is required to move M4 to Green

M4 moves to **Green** only when **all** of the following land together in a future run:

1. A committed seed list with one or more `status: "live"` entries backed by **real, externally
   reachable** seed/bootnode nodes.
2. `last_reachability_evidence` for each live entry: reproducible reachability proof (e.g. a
   timestamped external dial / handshake result) from outside the operator's own host/NAT.
3. Consistent `genesis_hash` / `genesis_file_sha256` matching the published genesis package.
4. Real (public) `node_id` / `peer_id` values intentionally published as live, with no secret
   material.

Until then, M4 stays a launch blocker.

## 8. What a future run must provide

Run 416 proved external TCP and KEMTLS reachability once using a temporary discarded identity.
A future run must deploy a **durably operated seed/bootnode** with an operator-supplied identity,
bind qualifying independent off-host evidence to that same identity, then create the **new**
`docs/release/public-devnet/network/devnet-seeds.live.json` with a published live entry.
Keep `devnet-seeds.live-candidate.json` and `devnet-seeds.placeholder.json` intact.
Complete the full `docs/release/public-devnet/network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md`
(including live `register-check`) before any M4 status change or readiness-matrix update.
That deployment work was **out of scope** for Run 357 (docs / artifact / verification only).

## 8a. Populating seed identity fields (Run 374, first-class command Run 375)

The per-seed `node_id` / `peer_id` / `validator_address` / `pqc_suite` /
`transport_security_mode` fields are produced by the Run 374 operator identity package
(`docs/release/public-devnet/identity/`). An operator generates candidate identity material with
the first-class `qbind-node identity generate` command (Run 375; the Run 374
`run_374_public_devnet_identity_generation_helper` example remains a thin wrapper), then maps the
resulting `public-identity.json` into a `seed_node` object. The command can emit the mapped object
directly:

```bash
qbind-node identity generate devnet seed "$OUT/seed"
qbind-node identity seed-candidate "$OUT/seed"   # prints a planned seed_node object
```

Candidate entries stay `status: "planned"` / `"placeholder"` with `last_reachability_evidence: null`
and require the operator to fill `p2p_host` / `p2p_multiaddr` / `operator` / `expected_genesis_hash`
— publishing a `node_id` here is **not** a live or reachability claim, and does **not** move M4.

**Run 376 — admission-check before publishing.** Before adding a candidate to a seed list, run the
non-mutating `qbind-node identity register-check` verifier. It validates the `public-identity.json`
against the operator-identity schema rules, maps it into a `devnet-seed-list.schema.json` `seed_node`
candidate against a target seed list, verifies the NodeId deterministically from the leaf cert, and
**fails closed** on private-material embedding, malformed fields, wrong environment, MainNet/TestNet
material, mismatched cert, `status=live` without reachability evidence, and `planned`+reachability:

```bash
qbind-node identity register-check "$OUT/seed/public-identity.json" \
    --seed-list docs/release/public-devnet/network/devnet-seeds.placeholder.json \
    --role seed --cert "$OUT/seed/leaf.cert.bin"
```

It opens **no** socket, mutates **no** state, and makes **no** live/reachability/M4 claim. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_376.md`.

**Run 377 — live-admission gate + reachability preflight (Route B / Partial-positive).** To admit a
*live* candidate, `register-check` requires a reachability-evidence reference:

```bash
qbind-node identity register-check "$OUT/seed/public-identity.json" \
    --seed-list docs/release/public-devnet/network/devnet-seeds.live-candidate.json \
    --role seed --cert "$OUT/seed/leaf.cert.bin" \
    --status live --reachability-evidence \
    docs/release/public-devnet/network/reachability/RUN_377_qbind-devnet-seed-1.md
```

This **accepts** only with the evidence reference and **fails closed** without it (and for
`planned`+reachability). Run 377 also boots a real loopback `qbind-node` P2P listener and dials it
same-host, but **external reachability from outside the operator host/NAT was NOT proven**, so the
committed candidate stays `status: planned` and **M4 stays Yellow**. The gate is a structural admission
decision, **not** a reachability proof (`m4_green_claim=false`). See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_377.md` and
`docs/release/public-devnet/network/reachability/RUN_377_qbind-devnet-seed-1.md`.

**Run 378 — external-reachability attempt (Route C).** Run 378 attempted Route A (a real externally
reachable seed proven from an independent external vantage point) but the sandboxed environment has
**no external ingress and no independent external vantage point**, so no real endpoint could be exposed
and external reachability could not be proven. Run 378 re-proves the same live-admission gate (against
`reachability/RUN_378_qbind-devnet-seed-1.md`) and the loopback preflight, keeps the committed candidate
at `status: planned`, and keeps **M4 Yellow**. The Route A infrastructure prerequisites are documented in
`docs/release/public-devnet/network/reachability/RUN_378_qbind-devnet-seed-1.md` §14. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_378.md`.

**Run 388 — external-reachability execution (Route C).** Run 388 executed the same Route A objective and
reached the **same Route C finding** as Run 378: the sandboxed environment has **no external ingress and no
independent off-host vantage point**, so no real endpoint could be exposed and external reachability could
not be proven. Run 388 re-proves the live-admission gate (against
`reachability/RUN_388_qbind-devnet-seed-1.md`) and the loopback preflight, keeps the committed candidate at
`status: planned`, and keeps **M4 Yellow**. The Route A infrastructure prerequisites are documented in
`docs/release/public-devnet/network/reachability/RUN_388_qbind-devnet-seed-1.md` §15. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_388.md`.

**Run 391 — external-reachability execution (Route C).** Run 391 re-executed the same Route A objective and
reached the **same Route C finding** as Run 378/388: the sandboxed environment has **no external ingress and no
independent off-host vantage point**, so no real endpoint could be exposed and external reachability could
not be proven. Run 391 re-proves the live-admission gate (against
`reachability/RUN_391_qbind-devnet-seed-1.md`) and the loopback preflight, keeps the committed candidate at
`status: planned`, and keeps **M4 Yellow**. The Route A infrastructure prerequisites are documented in
`docs/release/public-devnet/network/reachability/RUN_391_qbind-devnet-seed-1.md` §15. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_391.md`.

**Run 392 — seed-node operations runbook + M4 Route-A deployment checklist (Route B / docs-only).** Run
392 publishes the operator-facing `SEED_NODE_OPERATIONS.md`, `M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md`, and
`SEED_REACHABILITY_EVIDENCE_TEMPLATE.md` so it is unambiguous what a real seed operator must do before
M4 can move Green (durable identity custody, strict KEMTLS static-root startup, genesis pinning,
independent off-host external TCP + KEMTLS verification, seed-list promotion to `status: live`,
`register-check --status live` admission, and retirement). This is **docs + verification harness only**
(`scripts/devnet/run_392_public_devnet_seed_ops_route_a_checklist.sh`, `RESULT=POSITIVE`): it deploys no
seed, exposes no external endpoint, and **does not move M4 Green or M6 Green**. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_392.md`.

**Run 393 — real-external-reachability execution (Route C).** Run 393 executed the same Route A objective
following the Run 392 runbook / M4 Route-A checklist and reached the **same Route C finding** as
Run 378/388/391: the sandboxed environment has **no external ingress and no independent off-host vantage
point**, so no real endpoint could be exposed and external TCP + KEMTLS/static-root reachability could not
be proven. Run 393 re-proves the live-admission gate (against `reachability/RUN_393_qbind-devnet-seed-1.md`)
and the loopback preflight, keeps the committed candidate at `status: planned`, publishes **no**
`devnet-seeds.live.json`, and keeps **M4 Yellow**. The Route A infrastructure prerequisites are documented
in `docs/release/public-devnet/network/reachability/RUN_393_qbind-devnet-seed-1.md` §15. See
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_393.md`.

## Provenance

Full provenance (git commit, branch, clean/dirty state, artifact paths + hashes, Run 356 genesis
hash + file SHA-256, commands, test results, security scan, readiness deltas) is recorded in
`docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_357.md`.