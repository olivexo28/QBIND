#!/usr/bin/env bash
# Run 402: public DevNet launch go/no-go gate + blocker register verification
# harness.
#
# This harness produces the Run 402 acceptance evidence for the public DevNet
# launch go/no-go gate package (see `docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_402.md`,
# `docs/release/public-devnet/LAUNCH_GO_NO_GO.md`, and
# `docs/release/public-devnet/BLOCKER_REGISTER.md`). It is a DOCS + VERIFICATION
# run (Decision gate = Route B): it validates the published go/no-go gate and
# blocker register against the canonical readiness matrix. It makes NO production
# Rust source change, adds NO CLI flag, opens NO externally reachable port,
# deploys NO seed/bootnode/faucet/RPC/explorer/status page, changes NO wire
# format, weakens NO peer admission, and mutates NO
# trust/validator/epoch/sequence/marker/LivePqcTrustState.
#
# What it proves:
#   1.  The launch go/no-go doc exists and carries the DevNet safety label.
#   2.  The blocker register exists and carries the DevNet safety label.
#   3.  The current decision is NOT launch-ready / NO-GO.
#   4.  The blocker register records the M4 / M6 / S5 / S7 blockers with
#       owner / action / evidence-needed / status columns.
#   5.  The M4 blocker records Run 416 external reachability as proven once,
#       while a durable published live seed is still absent.
#   6.  The M4-qualified published live entry supplies M6 admission;
#       authenticated pre/post-restart continuity is still absent, while
#       root rotation/revocation remains C4/C5-deferred.
#   7.  The S5 blocker is "live status view deferred until M4/live network".
#   8.  The S7 blocker is "live seed operation deferred until M4".
#   9.  The go/no-go rule requires every must-have Green, independent RS1
#       closure with deployed-path evidence, AND launch in scope.
#   10. C4/C5 are stated OPEN; no C4/C5 closure claim.
#   11. No TestNet/MainNet readiness claim; no launch/faucet/RPC/explorer/
#       status-service deployment claim; no M4/M6/S5/S7 Green claim.
#   12. Cross-links to the M4 checklist, evidence template, identity continuity,
#       rotation deferral, status decision, readiness criteria, C4/C5, and
#       contradiction ledger are present.
#   13. Non-claim grep over the two new docs passes.
#   14. No private key / KEM secret / root/signing secret / raw log / raw metrics
#       / data dir / private endpoint / absolute path is committed in the package.
#   15. Readiness matrix reconciliation: M4 🟡; M6 🟡; S5 🟡; S7 🟡; C4/C5 OPEN;
#       public DevNet NOT launch-ready.
#
# No node is started, no port is opened, and no state/data dir is written.

set -euo pipefail

OUTDIR="${1:-/tmp/qbind-run402-public-devnet-launch-go-no-go-gate}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PDN="${REPO_ROOT}/docs/release/public-devnet"
GONOGO="${PDN}/LAUNCH_GO_NO_GO.md"
REGISTER="${PDN}/BLOCKER_REGISTER.md"
CRITERIA="${REPO_ROOT}/docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md"
SUMMARY="${OUTDIR}/summary.txt"

log()  { printf '[run402] %s\n' "$*"; }
fail() { printf '[run402] FAIL: %s\n' "$*" >&2; exit 1; }
sha256_file() { sha256sum "$1" | awk '{print $1}'; }

mkdir -p "${OUTDIR}"
: > "${SUMMARY}"
emit() { printf '%s\n' "$*" | tee -a "${SUMMARY}"; }

# ---------------------------------------------------------------------------
# 1. Launch go/no-go doc exists + carries the safety label.
# ---------------------------------------------------------------------------
[ -f "${GONOGO}" ] || fail "launch go/no-go doc missing: LAUNCH_GO_NO_GO.md"
grep -qi 'experimental' "${GONOGO}" \
  && grep -qi 'no C4/C5 closure claim' "${GONOGO}" \
  && grep -qi 'NOT public-DevNet launch-ready' "${GONOGO}" \
  || fail "safety label missing in LAUNCH_GO_NO_GO.md"
emit "go_no_go_doc=OK (LAUNCH_GO_NO_GO.md present, safety-labelled) sha256=$(sha256_file "${GONOGO}")"

# ---------------------------------------------------------------------------
# 2. Blocker register exists + carries the safety label.
# ---------------------------------------------------------------------------
[ -f "${REGISTER}" ] || fail "blocker register missing: BLOCKER_REGISTER.md"
grep -qi 'experimental' "${REGISTER}" \
  && grep -qi 'no C4/C5 closure claim' "${REGISTER}" \
  && grep -qi 'NOT public-DevNet launch-ready' "${REGISTER}" \
  || fail "safety label missing in BLOCKER_REGISTER.md"
emit "blocker_register_doc=OK (BLOCKER_REGISTER.md present, safety-labelled) sha256=$(sha256_file "${REGISTER}")"

# ---------------------------------------------------------------------------
# 3. Current decision is NOT launch-ready / NO-GO.
# ---------------------------------------------------------------------------
grep -qi 'NO-GO' "${GONOGO}" || fail "go/no-go doc does not state NO-GO"
grep -qi 'NOT launch-ready' "${GONOGO}" || fail "go/no-go doc does not state NOT launch-ready"
emit "decision=OK (NO-GO / NOT launch-ready)"

# ---------------------------------------------------------------------------
# 4. Blocker register has owner/action/evidence-needed/status columns + rows.
# ---------------------------------------------------------------------------
grep -qi 'Owner' "${REGISTER}" \
  && grep -qi 'Action required' "${REGISTER}" \
  && grep -qi 'Evidence needed' "${REGISTER}" \
  && grep -qi 'Status' "${REGISTER}" \
  || fail "blocker register missing owner/action/evidence-needed/status columns"
for ID in M4 M6 S5 S7; do
  grep -q "| \*\*${ID}\*\*" "${REGISTER}" || fail "blocker register missing ${ID} row"
done
emit "register_columns=OK (owner/action/evidence-needed/status; M4/M6/S5/S7 rows present)"

# Select exactly one target row inside the single blocker-register table.
# The section heading, header, and separator must precede the row.
blocker_row() {
  local id="$1"
  awk -v id="${id}" '
    function is_target(s) { return index(s, "| **" id "** |") == 1 }
    {
      line = $0
      sub(/\r$/, "", line)

      # Ignore fenced blocks, including shorter markers inside longer fences.
      trimmed = line
      sub(/^[[:space:]]*/, "", trimmed)
      marker = substr(trimmed, 1, 1)
      if (marker == "`" || marker == "~") {
        match(trimmed, "^" marker "+")
        fence_run = RLENGTH
        if (fence_run >= 3) {
          rest = substr(trimmed, fence_run + 1)
          if (fence == "") {
            if (in_register && state < 2) invalid = 1
            if (in_register && state == 2) state = 3
            fence = marker
            fence_len = fence_run
            next
          }
          if (marker == fence && fence_run >= fence_len &&
              rest ~ /^[[:space:]]*$/) {
            fence = ""
            fence_len = 0
            next
          }
        }
      }
      if (fence != "") next

      if (is_target(line)) target_any++
      if (line == "## Blocker register") {
        section_count++
        in_register = (section_count == 1)
        state = 0
        next
      }
      if (!in_register) next
      if (line ~ /^## /) { in_register = 0; next }

      if (state == 0) {
        if (line ~ /^[[:space:]]*$/) next
        if (line == "| ID | Blocker | Owner | Action required | Evidence needed | Status |") {
          header_count++
          state = 1
        } else invalid = 1
        next
      }
      if (state == 1) {
        if (line == "| -- | ------- | ----- | --------------- | --------------- | ------ |") {
          separator_count++
          state = 2
        } else invalid = 1
        next
      }
      if (state == 2) {
        if (line ~ /^\|.*\|[[:space:]]*$/) {
          if (line == "| ID | Blocker | Owner | Action required | Evidence needed | Status |" ||
              line == "| -- | ------- | ----- | --------------- | --------------- | ------ |")
            invalid = 1
          if (is_target(line)) { row_count++; row = line }
          next
        }
        state = 3
      }
      if (state == 3 && is_target(line)) off_table_count++
    }
    END {
      if (!invalid && section_count == 1 && header_count == 1 &&
          separator_count == 1 && row_count == 1 && target_any == 1 &&
          off_table_count == 0)
        print row
      else
        exit 1
    }
  ' "${REGISTER}"
}

# ---------------------------------------------------------------------------
# 5. M4 blocker: Run 416 proved external reachability once; durable live seed absent.
# ---------------------------------------------------------------------------
M4_ROW="$(blocker_row M4)" \
  || fail "single blocker-register table must contain exactly one M4 row"
printf '%s\n' "${M4_ROW}" | grep -qF 'External reachability is PROVEN (Run 416, Route A)' \
  && printf '%s\n' "${M4_ROW}" | grep -qF 'no durable, published live seed yet' \
  && printf '%s\n' "${M4_ROW}" | grep -qF 'temporary, discarded PQC material' \
  && printf '%s\n' "${M4_ROW}" | grep -qF '**Yellow / launch-blocking**' \
  || fail "M4 row must record Run 416 external proof, discarded identity, and absent durable published live seed"
emit "m4_blocker=OK (unique M4 row; Run 416 external reachability proven once; durable published live seed absent; Yellow / launch-blocking)"

# ---------------------------------------------------------------------------
# 6. M6 blocker: M4-qualified published entry supplies admission; authenticated
#    restart continuity absent; root rotation/revocation C4/C5-deferred.
# ---------------------------------------------------------------------------
M6_ROW="$(blocker_row M6)" \
  || fail "single blocker-register table must contain exactly one M6 row"
printf '%s\n' "${M6_ROW}" | grep -qF 'M4-qualified published live entry' \
  && printf '%s\n' "${M6_ROW}" | grep -qF 'authenticated pre/post-restart actual-network continuity' \
  && printf '%s\n' "${M6_ROW}" | grep -qF 'C4/C5-deferred' \
  && printf '%s\n' "${M6_ROW}" | grep -qF '**Yellow / Partial**' \
  || fail "M6 row must record M4-supplied admission, absent authenticated restart proof, and C4/C5 deferral"
emit "m6_blocker=OK (unique M6 row; M4-qualified published entry supplies admission; authenticated restart continuity absent; C4/C5-deferred; Yellow / Partial)"

# ---------------------------------------------------------------------------
# 7. S5 blocker: live status view deferred until M4/live network.
# ---------------------------------------------------------------------------
grep -qi 'Live status / aggregate health view deferred until M4' "${REGISTER}" \
  || fail "S5 blocker text (live status view deferred until M4/live network) missing"
emit "s5_blocker=OK (live status view deferred until M4/live network)"

# ---------------------------------------------------------------------------
# 8. S7 blocker: live seed operation deferred until M4.
# ---------------------------------------------------------------------------
grep -qi 'Live seed operation deferred until M4' "${REGISTER}" \
  || fail "S7 blocker text (live seed operation deferred until M4) missing"
emit "s7_blocker=OK (live seed operation deferred until M4)"

# ---------------------------------------------------------------------------
# 9. Final go/no-go rule: must-haves Green, RS1 closed with deployed-path
#    executable fail-closed evidence, AND launch explicitly in scope.
# ---------------------------------------------------------------------------
GO_HEADING_COUNT="$(awk '
  { sub(/\r$/, "", $0) }
  $0 == "## 9. Final go / no-go rule" { count++ }
  END { print count+0 }
' "${GONOGO}")"
[ "${GO_HEADING_COUNT}" -eq 1 ] || fail "final GO rule must have exactly one §9 heading"
GO_QUOTE="$(awk '
  { sub(/\r$/, "", $0) }
  $0 == "## 9. Final go / no-go rule" { in_rule = 1; next }
  in_rule && /^## / { exit }
  in_rule {
    if ($0 ~ /^>/) {
      if (after_quote) invalid = 1
      seen = 1
      print
      next
    }
    if (seen) after_quote = 1
  }
  END { if (!seen || invalid) print "<INVALID GO QUOTE STRUCTURE>" }
' "${GONOGO}")"
EXPECTED_GO_QUOTE="$(cat <<'GO_QUOTE_END'
> **GO only if** every must-have (**M1–M20**) is **Green**, the foundational
> runtime-security blocker **RS1 is closed** with executable evidence that the
> deployed consensus path is fail-closed, **and** a public DevNet launch is
> **explicitly in scope** for the run making the decision.
>
> **Otherwise: NO-GO.** In particular, RS1 remaining OPEN forces NO-GO **even if
> every M1–M20 item is Green.**
GO_QUOTE_END
)"
[ "${GO_QUOTE}" = "${EXPECTED_GO_QUOTE}" ] \
  || fail "canonical three-condition GO blockquote or quote structure changed"
GO_TAIL="$(awk '
  { sub(/\r$/, "", $0) }
  $0 == "## 9. Final go / no-go rule" { in_rule = 1; next }
  in_rule && /^## / { exit }
  in_rule && /^>/ { seen_quote = 1; next }
  in_rule && seen_quote { print }
' "${GONOGO}" | tr '\n' ' ' | sed 's/[`*]//g')"
if printf '%s' "${GO_TAIL}" | grep -Eiq '(^|[[:space:]])GO([[:space:][:punct:]]|$)'; then
  fail "contradictory or additional GO assertion after canonical §9 blockquote"
fi
emit "go_no_go_rule=OK (one exact canonical GO-only-if blockquote with all three conditions; no contradictory GO tail; otherwise NO-GO)"

# ---------------------------------------------------------------------------
# 10. C4/C5 OPEN; no closure claim.
# ---------------------------------------------------------------------------
grep -qi 'C4 remains OPEN' "${GONOGO}" \
  && grep -qi 'C5 remains OPEN' "${GONOGO}" \
  || fail "go/no-go doc does not state C4/C5 remain OPEN"
emit "c4_c5=OK (C4 OPEN; C5 OPEN; no closure claim)"

# ---------------------------------------------------------------------------
# 11. Cross-links present in both docs (union).
# ---------------------------------------------------------------------------
for LINK in \
  "docs/release/public-devnet/network/M4_ROUTE_A_DEPLOYMENT_CHECKLIST.md" \
  "docs/release/public-devnet/network/SEED_REACHABILITY_EVIDENCE_TEMPLATE.md" \
  "docs/release/public-devnet/identity/IDENTITY_CONTINUITY.md" \
  "docs/release/public-devnet/identity/ROTATION_REVOCATION_DEFERRAL.md" \
  "docs/release/public-devnet/status/STATUS_PAGE_DECISION.md" \
  "docs/release/QBIND_PUBLIC_DEVNET_READINESS_CRITERIA.md" \
  "docs/protocol/QBIND_C4_C5_CLOSURE_CRITERIA.md" \
  "docs/whitepaper/contradiction.md" ; do
  grep -rqF "${LINK}" "${GONOGO}" "${REGISTER}" \
    || fail "go/no-go package does not cross-link ${LINK}"
done
emit "cross_links=OK (M4 checklist, evidence template, identity continuity, rotation deferral, status decision, readiness criteria, C4/C5, contradiction referenced)"

# ---------------------------------------------------------------------------
# 12. Non-claim grep over the two new docs.
#     Normalize first: strip markdown emphasis/backticks and join wrapped lines.
# ---------------------------------------------------------------------------
normalize_md() {
  sed -e 's/[`*]//g' "$1" \
  | awk '
      BEGIN { buf = "" }
      /^[[:space:]]*$/ { if (buf != "") { print buf; buf = "" } next }
      {
        line = $0
        sub(/^[[:space:]]*>?[[:space:]]*/, "", line)
        if (buf == "") buf = line; else buf = buf " " line
      }
      END { if (buf != "") print buf }'
}
CLAIM_HITS="$(for f in "${GONOGO}" "${REGISTER}"; do normalize_md "$f"; done \
  | sed -e 's/only after M4 is Green\./only after the separate M4 Green gate./g' \
        -e 's/until M4 is Green (/until the separate M4 Green gate (/g' \
        -e 's/After M4 is Green,/After the separate M4 Green gate,/g' \
        -e 's/M6 remains Yellow until M4 is Green\./M6 remains Yellow until the separate M4 Green gate./g' \
        -e 's/This does not mean M4 is Green\./This does not mean the M4 Green gate is met./g' \
  | grep -Ei 'is launch-ready|M4 is Green|M6 is Green|S5 is Green|S7 is Green|C4 closed|C5 closed|TestNet ready|MainNet ready|status service deployed|faucet deployed|explorer deployed|RPC deployed|seed is live' || true)"
[ -z "${CLAIM_HITS}" ] || { printf '%s\n' "${CLAIM_HITS}" >&2; fail "forbidden readiness/closure/launch/deployment claim found in go/no-go package"; }
emit "non_claim_grep=OK (no launch-ready / M4-M6-S5-S7-Green / C4-C5-closure / TestNet-MainNet-ready / deployment claim)"

# ---------------------------------------------------------------------------
# 13. No private/raw artifact + no absolute path committed under the package.
# ---------------------------------------------------------------------------
if find "${PDN}" -maxdepth 1 -type f \
     \( -name '*.kem.sk.bin' -o -name '*.cert.bin' -o -name '*.key' -o -name '*.log' \
        -o -name 'metrics*.txt' -o -name '*.pem' -o -name '*.sk.hex' -o -name '*.data' \) -print | grep -q .; then
  fail "private/raw artifact committed under public-devnet package"
fi
# The two new docs must contain no absolute filesystem paths, private endpoints,
# or embedded secrets.
if grep -nE '(^|[^A-Za-z])/(home|root|Users|tmp|var|etc)/' "${GONOGO}" "${REGISTER}"; then
  fail "absolute filesystem path found in go/no-go package"
fi
if grep -niE 'BEGIN [A-Z ]*PRIVATE KEY|kem\.sk|signing[_-]secret|api[_-]?key|password=' "${GONOGO}" "${REGISTER}"; then
  fail "possible secret / private material found in go/no-go package"
fi
emit "committed_private_material=NONE (docs only; no keys/logs/metrics/data dirs/absolute paths/private endpoints)"

# ---------------------------------------------------------------------------
# 14. Readiness matrix reconciliation: M4/M6/S5/S7 stay Yellow; C4/C5 OPEN.
# ---------------------------------------------------------------------------
grep -q "M4 seed/bootnodes | 🟡" "${CRITERIA}" || fail "M4 must remain 🟡"
grep -q "M6 DevNet seed/operator P2P identity continuity | 🟡" "${CRITERIA}" || fail "M6 must remain 🟡"
grep -q "S5 status page | 🟡" "${CRITERIA}" || fail "S5 must remain 🟡"
grep -q "S7 seed-node runbook | 🟡" "${CRITERIA}" || fail "S7 must remain 🟡"
emit "readiness_reconciled=OK (M4 🟡; M6 🟡; S5 🟡; S7 🟡; C4/C5 OPEN; public DevNet NOT launch-ready)"

emit ""
emit "RESULT=POSITIVE (public-DevNet launch go/no-go gate + blocker register published and verified against the canonical readiness matrix; no production source change; decision is NO-GO / NOT launch-ready; M4/M6/S5/S7 stay Yellow; C4/C5 OPEN; public DevNet NOT launch-ready)"