//! R304 generic-listener rootless / empty-root fail-closed regression
//! (originally the R371 desired-refusal RED).
//!
//! PROVENANCE: authored as the R371 TEST-ONLY producer RED (owner Olive,
//! 2026-12-08) at pin `132a8a04b13bb10ba366d681c037069d2ecafaef`; its exact
//! source bytes are retained as history (SHA-256
//! 3822ffc9e947185ccdfc2ff0ee5d1ea2bec0e777b6369aa5c43a26f9466e0773). Promoted
//! under the R372 authorization to a TRACKED regression alongside the R304
//! fail-closed fix in `handshake.rs`, with comment/precision corrections only
//! (no assertion weakened, no control removed). At the pinned (pre-R372) code
//! these desired-refusal assertions FAIL (RED); after the R372 fix they PASS
//! (GREEN) and guard against regression of the fail-open.
//!
//! ## Desired security property (fail-closed)
//! A `Required` / `Optional` KEMTLS listener that is presented a client
//! `NetworkDelegationCert` whose ROOT signature does not verify under a trusted
//! root MUST refuse it at the certificate-verification boundary: it must NOT bump
//! the cert-accepted counter, MUST NOT complete mutual authentication, and MUST NOT
//! expose a cert-derived peer NodeId.
//!
//! ## What the pin actually does (the R304 generic-library fail-open)
//! In `qbind_net::handshake::parse_and_verify_client_cert`, when the resolved
//! `root_pk` is EMPTY — because `trusted_client_roots` is `None` (→ `Vec::new()`)
//! or a resolver returns `Some(empty)` — the guard `if !root_pk.is_empty()` is
//! false, so `verify_delegation_cert` (signature AND validity window) is SKIPPED;
//! `inc_accepted()` fires and `Ok(cert)` is returned. The forged-root cert is
//! therefore ACCEPTED. The desired-refusal assertions below consequently FAILED at
//! the pinned (pre-R372) code — that failure was the RED (evidence the generic
//! fail-open existed), NOT a passing security test. The R372 fix rejects the
//! empty/absent usable root BEFORE that skip, so these assertions now PASS; this
//! file is their regression guard.
//!
//! ## Crypto honesty
//! Real ML-KEM-768 (suite 100), real ChaCha20-Poly1305 (suite 101), and the REAL
//! ML-DSA-44 verifier (suite 100). No DummySig / mock verifier. The "forged" cert
//! carries a GENUINE ML-DSA-44 signature produced by an UNTRUSTED key, so it fails
//! real verification under any trusted root (proven by the forged-under-trusted-root
//! control) and is accepted on the empty-root path ONLY because the verifier is
//! skipped. All other cert fields and the ClientInit are valid.
//!
//! ## Scope fences
//! `inc_accepted` is a certificate-verification-boundary event, NOT a completed
//! transport. This file is the generic `qbind-net` library surface only; it does
//! NOT establish stock-node (release-binary) reachability (the stock
//! `P2pNodeBuilder` installs a NONEMPTY resolver for Required/Optional, and
//! `Disabled` never parses a client cert). Copied-cert/no-leaf-secret PoP (R337)
//! and startup wiring are different mechanisms and are out of scope here.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use qbind_crypto::{
    ml_dsa_44_sign_digest, ChaCha20Poly1305Backend, MlDsa44Backend, MlDsa44SignatureSuite,
    MlKem768Backend, StaticCryptoProvider, AEAD_SUITE_CHACHA20_POLY1305, KEM_SUITE_ML_KEM_768,
    ML_DSA_44_SIGNATURE_SIZE,
};
use qbind_hash::net::{derive_node_id_from_cert, network_delegation_cert_digest};
use qbind_net::{
    CertVerifyMetricsSink, ClientHandshake, ClientHandshakeConfig, KemPrivateKey, MutualAuthMode,
    ServerHandshake, ServerHandshakeConfig, TrustedClientRoots,
};
use qbind_wire::io::WireEncode;
use qbind_wire::net::NetworkDelegationCert;

// Canonical PQC transport suite ids (mirror the production real provider in
// qbind-node::p2p_node_builder::make_pqc_static_root_crypto_provider).
const SIG_SUITE: u8 = 100; // ML-DSA-44 (signature registry)
const ROOT_KEY_ID: [u8; 32] = [9u8; 32];

// ---------------------------------------------------------------------------
// Counting cert-verify metrics sink (observability only; does not alter result)
// ---------------------------------------------------------------------------
#[derive(Default)]
struct CountingSink {
    accepted: AtomicU64,
    unknown_root: AtomicU64,
    wrong_suite: AtomicU64,
    bad_signature: AtomicU64,
    validator_mismatch: AtomicU64,
    malformed: AtomicU64,
    expired: AtomicU64,
    revoked: AtomicU64,
}
impl CertVerifyMetricsSink for CountingSink {
    fn inc_accepted(&self) {
        self.accepted.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_unknown_root(&self) {
        self.unknown_root.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_wrong_suite(&self) {
        self.wrong_suite.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_bad_signature(&self) {
        self.bad_signature.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_validator_mismatch(&self) {
        self.validator_mismatch.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_malformed(&self) {
        self.malformed.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_expired(&self) {
        self.expired.fetch_add(1, Ordering::Relaxed);
    }
    fn inc_rejected_revoked(&self) {
        self.revoked.fetch_add(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
fn real_provider() -> Arc<StaticCryptoProvider> {
    Arc::new(
        StaticCryptoProvider::new()
            .with_kem_suite(Arc::new(MlKem768Backend::new()))
            .with_aead_suite(Arc::new(ChaCha20Poly1305Backend::new()))
            .with_signature_suite(Arc::new(MlDsa44SignatureSuite::new(SIG_SUITE))),
    )
}

fn kem_keypair() -> (Vec<u8>, Vec<u8>) {
    MlKem768Backend::generate_keypair().expect("ML-KEM-768 keygen")
}

fn dsa_keypair() -> (Vec<u8>, Vec<u8>) {
    MlDsa44Backend::generate_keypair().expect("ML-DSA-44 keygen")
}

/// Build a cert with the given fields and an (as-yet) empty signature.
fn base_cert(
    validator_id: [u8; 32],
    leaf_kem_pk: Vec<u8>,
    not_before: u64,
    not_after: u64,
) -> NetworkDelegationCert {
    NetworkDelegationCert {
        version: 1,
        validator_id,
        root_key_id: ROOT_KEY_ID,
        leaf_kem_suite_id: KEM_SUITE_ML_KEM_768,
        leaf_kem_pk,
        not_before,
        not_after,
        ext_bytes: Vec::new(),
        sig_suite_id: SIG_SUITE,
        sig_bytes: Vec::new(),
    }
}

/// Produce a GENUINE ML-DSA-44 signature over the cert digest with `sk`.
/// Signature bytes are NOT part of the digest preimage, so signing after the
/// other fields are fixed is correct.
fn sign_cert(cert: &NetworkDelegationCert, sk: &[u8]) -> Vec<u8> {
    let digest = network_delegation_cert_digest(cert);
    ml_dsa_44_sign_digest(sk, &digest).expect("ML-DSA-44 sign")
}

fn encode(cert: &NetworkDelegationCert) -> Vec<u8> {
    let mut out = Vec::new();
    cert.encode(&mut out);
    out
}

/// How the listener's `trusted_client_roots` is configured for a case.
enum Roots {
    /// `trusted_client_roots = None` → `root_pk = Vec::new()` → verify SKIPPED.
    Absent,
    /// resolver returns `Some(Vec::new())` → empty `root_pk` → verify SKIPPED.
    EmptyResolver,
    /// resolver returns `Some(root_vk)` (a real, nonempty ML-DSA-44 vk).
    Trusted(Vec<u8>),
    /// resolver returns `None` (unknown root) → fail-closed reject.
    Unknown,
}

struct Observed {
    refused: bool,
    err: Option<String>,
    mutual_auth_complete: bool,
    client_node_id: Option<[u8; 32]>,
    expected_cert_node_id: [u8; 32],
    accepted: u64,
    unknown_root: u64,
    bad_signature: u64,
    expired: u64,
}

/// Drive the generic `qbind-net` listener through `handle_client_init` with a
/// real-crypto client-init carrying `client_cert`, under `mode` and `roots`.
fn run_case(
    mode: MutualAuthMode,
    roots: Roots,
    client_cert: &NetworkDelegationCert,
    validator_id: [u8; 32],
) -> Observed {
    let provider = real_provider();

    // Server identity keys (real ML-KEM-768). The client encapsulates to
    // `server_ek`; the server decapsulates with `server_dk`.
    let (server_ek, server_dk) = kem_keypair();
    let server_cert = base_cert(validator_id, server_ek.clone(), 0, u64::MAX);
    // Server's own cert signature is never verified on the listen path; a
    // correctly-sized placeholder keeps the encoding well-formed.
    let mut server_cert = server_cert;
    server_cert.sig_bytes = vec![0u8; ML_DSA_44_SIGNATURE_SIZE];
    let server_cert_bytes = encode(&server_cert);

    let trusted: Option<TrustedClientRoots> = match roots {
        Roots::Absent => None,
        Roots::EmptyResolver => Some(TrustedClientRoots::new(|_: &[u8; 32]| Some(Vec::new()))),
        Roots::Trusted(vk) => {
            Some(TrustedClientRoots::new(move |_: &[u8; 32]| Some(vk.clone())))
        }
        Roots::Unknown => Some(TrustedClientRoots::new(|_: &[u8; 32]| None)),
    };

    let sink = Arc::new(CountingSink::default());
    let dyn_sink: Arc<dyn CertVerifyMetricsSink> = sink.clone();

    let server_cfg = ServerHandshakeConfig {
        kem_suite_id: KEM_SUITE_ML_KEM_768,
        aead_suite_id: AEAD_SUITE_CHACHA20_POLY1305,
        crypto: provider.clone(),
        local_root_network_pk: vec![0u8; 32],
        local_delegation_cert: server_cert_bytes,
        local_kem_sk: Arc::new(KemPrivateKey::new(server_dk)),
        kem_metrics: None,
        cookie_config: None,
        local_validator_id: validator_id,
        mutual_auth_mode: mode,
        trusted_client_roots: trusted,
        cert_verify_metrics: Some(dyn_sink),
        leaf_cert_revocations: None,
    };

    let client_cfg = ClientHandshakeConfig {
        kem_suite_id: KEM_SUITE_ML_KEM_768,
        aead_suite_id: AEAD_SUITE_CHACHA20_POLY1305,
        crypto: provider.clone(),
        peer_root_network_pk: vec![0u8; 32],
        kem_metrics: None,
        local_delegation_cert: Some(encode(client_cert)),
        cert_verify_metrics: None,
        leaf_cert_revocations: None,
    };

    let mut client = ClientHandshake::new(client_cfg, [7u8; 32]);
    let client_init = client
        .start(validator_id, &server_ek)
        .expect("client.start must build a v2 ClientInit (fixture, not a security assertion)");

    let mut server = ServerHandshake::new(server_cfg, [1u8; 32]);
    let res = server.handle_client_init(provider.as_ref(), &client_init);

    let (refused, err, mac, cnid) = match res {
        Ok((_accept, r)) => (false, None, r.mutual_auth_complete, r.client_node_id),
        Err(e) => (true, Some(format!("{:?}", e)), false, None),
    };

    Observed {
        refused,
        err,
        mutual_auth_complete: mac,
        client_node_id: cnid,
        expected_cert_node_id: derive_node_id_from_cert(client_cert),
        accepted: sink.accepted.load(Ordering::Relaxed),
        unknown_root: sink.unknown_root.load(Ordering::Relaxed),
        bad_signature: sink.bad_signature.load(Ordering::Relaxed),
        expired: sink.expired.load(Ordering::Relaxed),
    }
}

fn log_observed(label: &str, o: &Observed) {
    let node_matches_cert = o.client_node_id == Some(o.expected_cert_node_id);
    eprintln!(
        "[R371][{label}] STAGE OBSERVATION (pre-assertion): accepted={} unknown_root={} \
         bad_signature={} expired={} refused={} err={:?} mutual_auth_complete={} \
         client_node_id_is_some={} client_node_id_matches_cert={}",
        o.accepted,
        o.unknown_root,
        o.bad_signature,
        o.expired,
        o.refused,
        o.err,
        o.mutual_auth_complete,
        o.client_node_id.is_some(),
        node_matches_cert,
    );
}

/// A structurally-valid client cert whose ROOT signature is a genuine ML-DSA-44
/// signature by an UNTRUSTED (wrong) key — i.e. deliberately invalid under any
/// trusted root. Returns the cert (leaf KEM pk is a real ML-KEM-768 key).
fn forged_root_client_cert(validator_id: [u8; 32], not_after: u64) -> NetworkDelegationCert {
    let (client_leaf_ek, _client_leaf_dk) = kem_keypair();
    let (_wrong_vk, wrong_sk) = dsa_keypair(); // untrusted signer
    let mut cert = base_cert(validator_id, client_leaf_ek, 0, not_after);
    cert.sig_bytes = sign_cert(&cert, &wrong_sk);
    cert
}

/// A valid client cert signed by `root_sk`; the resolver returns the matching
/// `root_vk`. Used for the valid/positive control.
fn valid_client_cert(validator_id: [u8; 32], root_sk: &[u8]) -> NetworkDelegationCert {
    let (client_leaf_ek, _client_leaf_dk) = kem_keypair();
    let mut cert = base_cert(validator_id, client_leaf_ek, 0, u64::MAX);
    cert.sig_bytes = sign_cert(&cert, root_sk);
    cert
}

fn vid() -> [u8; 32] {
    let mut v = [0u8; 32];
    v[0..6].copy_from_slice(b"val-42");
    v
}

// ===========================================================================
// FOUR PRIMARY DESIRED-REFUSAL RED CASES
//   Required / Optional  ×  (absent resolver | empty-resolver)
// Each asserts the desired FAIL-CLOSED behavior; at the pin these FAIL = RED.
// ===========================================================================

fn primary_red(label: &str, mode: MutualAuthMode, roots: Roots) {
    let validator_id = vid();
    let cert = forged_root_client_cert(validator_id, u64::MAX);
    let o = run_case(mode, roots, &cert, validator_id);
    log_observed(label, &o);

    // --- First (primary) desired-refusal assertion: at the pin this FAILS (RED)
    //     because the verifier is skipped on the empty-root path and the
    //     forged-root cert is accepted at the cert-verification boundary. ---
    assert_eq!(
        o.accepted, 0,
        "RED[{label}]: forged-root client cert must NOT be accepted at the \
         cert-verification boundary when the resolved trusted root is empty \
         (verify_delegation_cert is skipped at the pin)"
    );
    // Secondary desired-refusal assertions (also RED at the pin).
    assert!(
        o.refused,
        "RED[{label}]: handle_client_init must REFUSE the forged-root client cert"
    );
    assert!(
        !o.mutual_auth_complete,
        "RED[{label}]: mutual authentication must NOT complete for a forged-root cert"
    );
    assert!(
        o.client_node_id.is_none(),
        "RED[{label}]: no cert-derived peer NodeId must be exposed for a forged-root cert"
    );
}

#[test]
fn red_required_absent_trusted_roots() {
    primary_red("required/absent-roots", MutualAuthMode::Required, Roots::Absent);
}

#[test]
fn red_required_empty_resolver() {
    primary_red(
        "required/empty-resolver",
        MutualAuthMode::Required,
        Roots::EmptyResolver,
    );
}

#[test]
fn red_optional_absent_trusted_roots() {
    primary_red("optional/absent-roots", MutualAuthMode::Optional, Roots::Absent);
}

#[test]
fn red_optional_empty_resolver() {
    primary_red(
        "optional/empty-resolver",
        MutualAuthMode::Optional,
        Roots::EmptyResolver,
    );
}

// ===========================================================================
// OPTIONAL expired-cert desired-refusal oracle on the empty-root path. ("Optional"
// = an optional oracle, NOT MutualAuthMode::Optional — this case runs Required.)
// The forged cert is BOTH forged-root AND expired, so on the empty-root path the
// ENTIRE verify_delegation_cert (signature AND the validity window) is skipped and
// the cert is accepted. Desired: refuse. Pre-R372 (at the pin): accepted → RED;
// after the R372 fix: rejected before the skip → PASS. This CORROBORATES that the
// validity-window check is bypassed as part of the same empty-root skip; it is NOT
// an independent signed-expiry proof, and the validity-window gap as an independent
// check remains source-only / OPEN.
// ===========================================================================
#[test]
fn red_expired_cert_empty_root_optional_oracle() {
    let validator_id = vid();
    // not_after = 1 (far in the past) → expired relative to wall-clock.
    let cert = forged_root_client_cert(validator_id, 1);
    let o = run_case(MutualAuthMode::Required, Roots::Absent, &cert, validator_id);
    log_observed("expired/empty-root", &o);
    assert_eq!(
        o.accepted, 0,
        "RED[expired/empty-root]: an expired cert must NOT be accepted; on the \
         empty-root path the validity-window check is skipped along with signature"
    );
    assert!(
        o.refused,
        "RED[expired/empty-root]: handle_client_init must refuse the expired cert"
    );
}

// ===========================================================================
// CONTROLS — these assert DESIRED behavior and PASS both pre- and post-R372.
// They DIRECTLY rule out: blanket rejection (valid-root accepts), blanket
// acceptance (unknown-root rejects), KEM/AEAD setup errors (valid-root completes
// the server side), and any DummySig/mock verifier (real ML-DSA-44 rejects the
// forged signature). NOTE: there is NO dedicated malformed-parse or wrong-suite
// control case in this file; those reasons are only INDIRECTLY implied (the
// valid-root control shows suite 100 resolves to the real verifier and that
// well-formed certs parse), not directly tested here.
// ===========================================================================

/// Valid cert under a real nonempty trusted root is accepted and the SERVER-SIDE
/// handshake emits a `ServerAccept` over the real ML-KEM-768 + ChaCha20-Poly1305
/// path (server-side only: `run_case` drives `handle_client_init`; the client
/// never processes the returned `ServerAccept`, so this is NOT an end-to-end
/// session). `mutual_auth_complete` / `client_node_id` here are the server-side
/// `HandshakeResult` fields set at the cert-verification boundary. Proves the real
/// ML-DSA-44 verify path runs (not blanket rejection, no KEM/AEAD setup error).
fn control_valid_root_accepts(label: &str, mode: MutualAuthMode) {
    let validator_id = vid();
    let (root_vk, root_sk) = dsa_keypair();
    let cert = valid_client_cert(validator_id, &root_sk);
    let o = run_case(mode, Roots::Trusted(root_vk), &cert, validator_id);
    log_observed(label, &o);
    assert!(
        !o.refused,
        "CONTROL[{label}]: a valid cert under a real trusted root must be accepted (got err {:?})",
        o.err
    );
    assert_eq!(
        o.accepted, 1,
        "CONTROL[{label}]: accepted counter must bump exactly once for a valid cert"
    );
    assert!(
        o.mutual_auth_complete,
        "CONTROL[{label}]: mutual auth must complete for a valid cert under a trusted root"
    );
    assert_eq!(
        o.client_node_id,
        Some(o.expected_cert_node_id),
        "CONTROL[{label}]: cert-derived NodeId must be exposed for a verified cert"
    );
}

/// An INDEPENDENTLY GENERATED forged-root cert of the SAME CONSTRUCTION (a genuine
/// ML-DSA-44 signature by a fresh untrusted key — each `forged_root_client_cert()`
/// call makes fresh keypairs, so this is NOT byte-identical to the RED cert, only
/// identical in construction), under a real nonempty trusted root, is REJECTED by
/// the real ML-DSA-44 verifier. Proves such a forged cert is genuinely invalid and
/// that the verifier rejects it when it is not skipped — isolating the empty-root
/// skip as the sole cause of the (pre-R372) RED acceptance above.
fn control_forged_under_trusted_root_rejected(label: &str, mode: MutualAuthMode) {
    let validator_id = vid();
    let (root_vk, _root_sk) = dsa_keypair();
    let cert = forged_root_client_cert(validator_id, u64::MAX);
    let o = run_case(mode, Roots::Trusted(root_vk), &cert, validator_id);
    log_observed(label, &o);
    assert!(
        o.refused,
        "CONTROL[{label}]: forged-root cert must be rejected under a real trusted root"
    );
    assert_eq!(
        o.accepted, 0,
        "CONTROL[{label}]: forged-root cert must not bump accepted under a trusted root"
    );
    assert_eq!(
        o.bad_signature, 1,
        "CONTROL[{label}]: forged signature must map to the bad_signature reason"
    );
    assert_eq!(
        o.err.as_deref(),
        Some("KeySchedule(\"signature verify error\")"),
        "CONTROL[{label}]: expected a signature-verify error variant"
    );
}

/// Unknown-root lookup (resolver returns None) fails closed.
fn control_unknown_root_rejected(label: &str, mode: MutualAuthMode) {
    let validator_id = vid();
    let cert = forged_root_client_cert(validator_id, u64::MAX);
    let o = run_case(mode, Roots::Unknown, &cert, validator_id);
    log_observed(label, &o);
    assert!(
        o.refused,
        "CONTROL[{label}]: unknown-root cert must be rejected"
    );
    assert_eq!(
        o.unknown_root, 1,
        "CONTROL[{label}]: unknown-root must map to the unknown_root reason"
    );
    assert_eq!(
        o.err.as_deref(),
        Some("ClientCertInvalid(\"untrusted root\")"),
        "CONTROL[{label}]: expected the untrusted-root error variant"
    );
}

#[test]
fn control_required_valid_root_accepts() {
    control_valid_root_accepts("ctl-required/valid-root", MutualAuthMode::Required);
}
#[test]
fn control_optional_valid_root_accepts() {
    control_valid_root_accepts("ctl-optional/valid-root", MutualAuthMode::Optional);
}
#[test]
fn control_required_forged_under_trusted_root_rejected() {
    control_forged_under_trusted_root_rejected("ctl-required/forged-under-root", MutualAuthMode::Required);
}
#[test]
fn control_optional_forged_under_trusted_root_rejected() {
    control_forged_under_trusted_root_rejected("ctl-optional/forged-under-root", MutualAuthMode::Optional);
}
#[test]
fn control_required_unknown_root_rejected() {
    control_unknown_root_rejected("ctl-required/unknown-root", MutualAuthMode::Required);
}
#[test]
fn control_optional_unknown_root_rejected() {
    control_unknown_root_rejected("ctl-optional/unknown-root", MutualAuthMode::Optional);
}
