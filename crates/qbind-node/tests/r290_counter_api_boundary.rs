//! R290 — downstream (external-crate) API boundary for the active-peer
//! publication counter (`qbind_p2p_active_peer_publications_total`).
//!
//! An integration test under `tests/` is compiled as a SEPARATE crate that
//! depends on the `qbind-node` library through its PUBLIC API only — exactly
//! what an ordinary downstream library caller sees. It therefore cannot name
//! `pub(crate)` items.
//!
//! Read-only control (this test): the public numeric read is reachable and
//! returns a `u64`; the public `/metrics` render exposes the same read-only
//! series. No public accessor hands out a writable atomic.
//!
//! After the R290 correction the former writable operations are NO LONGER part
//! of the public API (both narrowed to `pub(crate)`), so a downstream caller
//! cannot obtain a writable atomic or rebind the service counter:
//!   - `P2pMetrics::active_peer_publications_counter(&self) -> Arc<AtomicU64>`
//!   - `TcpKemTlsP2pService::set_active_peer_publications_counter(&self, Arc<AtomicU64>)`
//! Attempting either from an external crate fails to compile with E0624
//! ("associated function `…` is private"). The exact probe snippet and the
//! captured before/after diagnostics are retained in the R290 evidence bundle
//! (`candidate/r290_writable_probe_negative.rs`,
//! `candidate/results_boundary_before.txt`, `candidate/results_boundary_after.txt`).

use qbind_node::NodeMetrics;

#[test]
fn r290_public_numeric_read_is_reachable_downstream() {
    // A downstream caller can hold the shared exporter and READ the value.
    let nm = NodeMetrics::new();
    let p2p = nm.p2p_arc(); // Arc<P2pMetrics> — public
    let value: u64 = p2p.active_peer_publications_total(); // public read -> u64
    assert_eq!(value, 0, "a fresh exporter reads zero");

    // The public render exposes exactly one unlabeled series carrying that read.
    let rendered = nm.format_metrics();
    let hits: Vec<&str> = rendered
        .lines()
        .filter(|l| l.starts_with("qbind_p2p_active_peer_publications_total"))
        .collect();
    assert_eq!(
        hits,
        vec!["qbind_p2p_active_peer_publications_total 0"],
        "exactly one unlabeled read-only series, value 0"
    );
}
