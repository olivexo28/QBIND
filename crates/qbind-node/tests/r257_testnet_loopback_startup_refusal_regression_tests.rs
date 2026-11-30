//! R257 — keyless regression test for the R256 source-coverage gap:
//! ordinary TestNet validator startup must refuse `LoopbackTesting`
//! **before** it accesses a local signer.
//!
//! R256 established (read-only source review) that the stock binary at pin
//! `28fa8bb4b6a1d04104ec96f83b6b1ae13cdee67f` has no production edge enforcing
//! `validate_signer_mode_for_testnet` on the ordinary validator startup path:
//! `run_p2p_consensus_security_preflight` calls
//! `load_validator_signer_from_config` (main.rs:5722) with no environment
//! guard, and `main.rs` only runs the per-mode signer policy for `--profile
//! mainnet`. These tests exercise that requirement through the **real binary**
//! (the only place the startup boundary lives — the preflight is bin-private),
//! keylessly, via `CARGO_BIN_EXE_qbind-node`.
//!
//! Observable boundary. The binary logs exactly one `Run 032: validator
//! signer …` line the moment it *accesses* the local signer
//! (`load_validator_signer_from_config`): "validator signer loaded",
//! "validator signer not loaded — … keystore_path is not set", or "validator
//! signer load FAILED — …". That line is the positive signer-access marker.
//!
//! Ordering oracle (positive; not "absent line alone"). The PERMITTED control
//! (`EncryptedFsV1`) runs with the SAME keyless inputs except `signer_mode`
//! and positively demonstrates that reaching signer access emits
//! `Run 032: validator signer …` together with a distinguishable downstream
//! missing-prerequisite (`QBIND_VALIDATOR_KEY_PASSPHRASE … not set`). Because
//! the control proves that reaching signer access emits that line, a PROHIBITED
//! leg that instead emits the policy refusal (`FORBIDDEN for TestNet`) WITHOUT
//! that line must have refused *before* signer access. The policy refusal is
//! itself a PRESENT positive marker; exit status alone never distinguishes the
//! legs (all exit non-zero here).
//!
//! Expected pre-fix result at the unmodified pin. The two PROHIBITED tests
//! assert the DESIRED post-fix behavior and therefore FAIL at `28fa8bb4`: the
//! binary accesses the signer (the `Run 032: validator signer` line appears)
//! and emits no `FORBIDDEN for TestNet` refusal. These failures are the point
//! of the regression test and must not be weakened or masked; they will pass
//! once a production policy gate refuses `LoopbackTesting` on TestNet before
//! `load_validator_signer_from_config`. The PERMITTED control passes at the pin.
//!
//! Keyless / bounded. No key material is written, no peers are configured, no
//! signing occurs; each run exits non-zero at the mandatory-timeout refusal
//! well before any listener opens. A watchdog bounds every spawn.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Positive marker substrings (anchored to main.rs / node_config.rs at the pin)
// ---------------------------------------------------------------------------

/// Printed by Run 032 the instant the local signer is accessed
/// (`load_validator_signer_from_config`), in every outcome variant. Its
/// presence == the signer-access boundary was reached.
const SIGNER_ACCESS_MARKER: &str = "Run 032: validator signer";

/// The TestNet signer-mode policy refusal substring
/// (`validate_signer_mode_for_testnet`, node_config.rs). Its presence == a
/// policy-specific refusal fired. ABSENT at the unmodified pin (the R256 gap).
const TESTNET_POLICY_REFUSAL_MARKER: &str = "FORBIDDEN for TestNet";

/// Distinguishable downstream missing-prerequisite reached by the PERMITTED
/// `EncryptedFsV1` mode once signer access is attempted (encrypted-fs needs a
/// passphrase). Proves the control reached the signer-access boundary.
const ENCRYPTED_FS_MISSING_PREREQ_MARKER: &str =
    "QBIND_VALIDATOR_KEY_PASSPHRASE environment variable is not set";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn qbind_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qbind-node"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "qbind-r257-{}-{}-{}",
        tag,
        std::process::id(),
        Instant::now().elapsed().as_nanos()
            ^ std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
    ));
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

struct Run {
    code: Option<i32>,
    stderr: String,
    timed_out: bool,
}

/// Spawn the binary, capture stderr, and bound the run with a watchdog. The
/// startup output is small (well under a pipe buffer) and every exercised path
/// exits non-zero quickly, so polling `try_wait` without draining mid-run is
/// safe here.
fn run_bounded(args: &[String], timeout: Duration) -> Run {
    let mut child = Command::new(qbind_node_bin())
        .args(args)
        .env_remove("QBIND_VALIDATOR_KEY_PASSPHRASE")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qbind-node");

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let code: Option<i32>;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                code = status.code();
                break;
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    code = status.and_then(|s| s.code());
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let mut stderr = String::new();
    if let Some(mut es) = child.stderr.take() {
        let _ = es.read_to_string(&mut stderr);
    }

    Run {
        code,
        stderr,
        timed_out,
    }
}

const RUN_TIMEOUT: Duration = Duration::from_secs(45);

/// Common keyless argv for an ordinary TestNet p2p validator start that reaches
/// the signer-access preflight. `keystore_dir` is an EMPTY directory (no key
/// material); no static peers; ephemeral listen addr (never bound — the node
/// exits at the mandatory-timeout refusal first).
fn testnet_p2p_base(data_dir: &PathBuf, keystore_dir: &PathBuf) -> Vec<String> {
    vec![
        "--network-mode".to_string(),
        "p2p".to_string(),
        "--enable-p2p".to_string(),
        "--validator-id".to_string(),
        "1".to_string(),
        "--p2p-listen-addr".to_string(),
        "127.0.0.1:0".to_string(),
        "--data-dir".to_string(),
        data_dir.display().to_string(),
        "--signer-keystore-path".to_string(),
        keystore_dir.display().to_string(),
    ]
}

fn empty_keystore(dir: &PathBuf) -> PathBuf {
    let ks = dir.join("keystore_empty");
    std::fs::create_dir_all(&ks).expect("create empty keystore dir");
    ks
}

// ---------------------------------------------------------------------------
// PERMITTED control — passes at the pin.
// ---------------------------------------------------------------------------

/// `EncryptedFsV1` on TestNet is a permitted production mode: ordinary startup
/// must NOT policy-refuse it, and must instead REACH the signer-access boundary
/// and report a distinguishable downstream missing-prerequisite. This anchors
/// the ordering oracle used by the prohibited tests.
#[test]
fn testnet_encrypted_fs_reaches_signer_access_with_downstream_missing_prereq() {
    let dir = tmpdir("permit-encfs");
    let ks = empty_keystore(&dir);
    let data = dir.join("data");
    let mut args = vec!["--env".to_string(), "testnet".to_string()];
    args.extend(testnet_p2p_base(&data, &ks));
    args.extend(["--signer-mode".to_string(), "encrypted-fs".to_string()]);

    let r = run_bounded(&args, RUN_TIMEOUT);

    assert!(!r.timed_out, "permitted control must exit on its own; it hung");
    assert_eq!(
        r.code,
        Some(1),
        "permitted control exits non-zero on the missing prerequisite; stderr=\n{}",
        r.stderr
    );
    // Positive: the signer-access boundary was reached.
    assert!(
        r.stderr.contains(SIGNER_ACCESS_MARKER),
        "EncryptedFsV1 startup must REACH the signer-access boundary \
         (expected a `{SIGNER_ACCESS_MARKER} …` line); stderr=\n{}",
        r.stderr
    );
    // Positive: the distinguishable downstream missing-prerequisite.
    assert!(
        r.stderr.contains(ENCRYPTED_FS_MISSING_PREREQ_MARKER),
        "EncryptedFsV1 startup must reach the encrypted-fs downstream \
         missing-prerequisite; stderr=\n{}",
        r.stderr
    );
    // The policy must NOT over-fire on a permitted mode.
    assert!(
        !r.stderr.contains(TESTNET_POLICY_REFUSAL_MARKER),
        "EncryptedFsV1 is permitted on TestNet and must not be policy-refused; \
         stderr=\n{}",
        r.stderr
    );
}

// ---------------------------------------------------------------------------
// PROHIBITED — expected pre-fix FAILURES at the unmodified pin.
// ---------------------------------------------------------------------------

/// No-profile TestNet default. `--env testnet` with no `--signer-mode` resolves
/// `signer_mode = LoopbackTesting` (NodeConfig::new default). Ordinary startup
/// must refuse it with a policy-specific diagnostic BEFORE accessing the signer.
///
/// EXPECTED PRE-FIX FAILURE at `28fa8bb4`: the binary accesses the signer (the
/// `Run 032: validator signer` line appears) and emits no `FORBIDDEN for
/// TestNet` refusal. Do not weaken.
#[test]
fn testnet_loopback_no_profile_refused_before_signer_access() {
    let dir = tmpdir("prohibit-noprofile");
    let ks = empty_keystore(&dir);
    let data = dir.join("data");
    let mut args = vec!["--env".to_string(), "testnet".to_string()];
    args.extend(testnet_p2p_base(&data, &ks));
    // no --signer-mode: resolved default is LoopbackTesting.

    let r = run_bounded(&args, RUN_TIMEOUT);
    assert!(!r.timed_out, "startup must exit on its own; it hung");

    // (1) A policy-specific refusal must be present (PRESENT positive marker).
    assert!(
        r.stderr.contains(TESTNET_POLICY_REFUSAL_MARKER),
        "TestNet default (LoopbackTesting) must be refused by a policy-specific \
         diagnostic (`{TESTNET_POLICY_REFUSAL_MARKER}`); stderr=\n{}",
        r.stderr
    );
    // (2) Ordering: the refusal precedes signer access, so the signer-access
    // marker (which the permitted control proves accompanies signer access)
    // must be ABSENT.
    assert!(
        !r.stderr.contains(SIGNER_ACCESS_MARKER),
        "refusal must occur BEFORE signer access: no `{SIGNER_ACCESS_MARKER}` \
         line may appear; stderr=\n{}",
        r.stderr
    );
}

/// TestNet preset explicitly overridden to LoopbackTesting:
/// `--profile testnet-alpha --signer-mode loopback-testing`. Same requirement.
///
/// EXPECTED PRE-FIX FAILURE at `28fa8bb4` (same reason). Do not weaken.
#[test]
fn testnet_preset_override_loopback_refused_before_signer_access() {
    let dir = tmpdir("prohibit-preset");
    let ks = empty_keystore(&dir);
    let data = dir.join("data");
    let mut args = vec![
        "--profile".to_string(),
        "testnet-alpha".to_string(),
    ];
    args.extend(testnet_p2p_base(&data, &ks));
    args.extend(["--signer-mode".to_string(), "loopback-testing".to_string()]);

    let r = run_bounded(&args, RUN_TIMEOUT);
    assert!(!r.timed_out, "startup must exit on its own; it hung");

    assert!(
        r.stderr.contains(TESTNET_POLICY_REFUSAL_MARKER),
        "TestNet preset overridden to LoopbackTesting must be refused by a \
         policy-specific diagnostic (`{TESTNET_POLICY_REFUSAL_MARKER}`); \
         stderr=\n{}",
        r.stderr
    );
    assert!(
        !r.stderr.contains(SIGNER_ACCESS_MARKER),
        "refusal must occur BEFORE signer access: no `{SIGNER_ACCESS_MARKER}` \
         line may appear; stderr=\n{}",
        r.stderr
    );
}
