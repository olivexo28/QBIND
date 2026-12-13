//! R428-B1H FINALIZED startup-guard regression PROPOSAL (UNAPPROVED, UNCOMPILED) —
//! GENERATED from the frozen matrix (QBIND_R428_B1_Regression_Matrix.json, sha256
//! 07d447f0…). The 55 guard functions, IDs, argv, fixtures and diagnostic contracts are
//! unchanged from the received B1 source EXCEPT that d_bytes_unchanged is enabled for the
//! seven regular_file_D ordinary-relocation rows (O02/O05/O08/O11/O14/O17/O20). Finalized
//! corrections over R428-B1H: (1) a combined-failure policy (`Fail`) so neither a primary
//! setup/spawn/reader-construction/missing-capture failure nor a secondary evidence-write
//! failure is ever silently dropped, applied identically to raw-artifact and final-metadata
//! writes; (2) a SINGLE finalize_row() path that every classification funnels through AFTER
//! owned cleanup — setup error, spawn error, reader-construction error, and run outcome —
//! with a five-state `Stage` (`NotAttempted`/`Attempted`/`Started`/`Reaped`/`DrainsCompleted`)
//! that records the state REACHED on each executed row (NOT a machine-enforced monotonic
//! transition); ALL setup fallibility (tempdir, dir creation, fixture provisioning, lock) is
//! routed through fail_setup, and `attempted` is recorded before any fallible setup; the
//! owner is constructed before the reader drains, which are built with the RECOVERABLE
//! std::thread::Builder so a construction failure is cleaned up (collapse) and finalized as
//! an explicit row, never an escaping panic; cleanup success is recorded only from OBSERVED
//! waits and destructors never panic; (3) exact_line matches a complete LF/CRLF line with an
//! explicit EOF-line policy (the unterminated final fragment is compared verbatim, bare CR
//! not stripped); (4) a shared file-preservation verifier; (5) checked, lossless raw-byte
//! artifacts with retained completion/drop status and STRICT-UTF-8 diagnostic matching.
//! Helper controls r428h_01..11 run inside run_helper(), which RETAINS each control's outcome
//! (pass OR fail, including a setup panic) to the retained evidence root before reporting and
//! surfaces any retention-write failure; r428h_08..11 drive the REAL finalize_row with
//! injected/real spawn errors, an evidence-write failure, a failed wait, and a REAL
//! reader-construction failure (OS-evidence vs injected-interface results are labeled in that
//! section). NOT compiled, NOT run, NOT applied; type correctness and the B 18/37 vs P 55/0
//! differential are unestablished here and remain preconditions of a future owner-approved
//! attempt. Real-binary differential suite: identical source + candidate assertions in both lanes.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::Read;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qbind_node::restore_completion::acquire_destination_lock;

const CAP: usize = 524_288; // 512 KiB per stream
const DEADLINE: Duration = Duration::from_secs(30);
const SYNTH: &[u8] = b"R428-B1 synthetic destination bytes\n";

// ---- Correction 1 & 6: completion-aware capture with byte/dropped accounting ----
#[derive(Debug)]
enum Completion {
    CleanEof,
    ReadError(String),
}
#[derive(Debug)]
struct Capture {
    bytes: Vec<u8>,
    dropped: u64,
    completion: Completion,
}
impl Capture {
    // Accepted only on a clean EOF with zero dropped bytes; a read error or any
    // drop is retained in the record and rejects acceptance (F4/req.5: completion
    // and drop status are preserved, never collapsed into the text).
    fn accepted(&self) -> bool {
        matches!(self.completion, Completion::CleanEof) && self.dropped == 0
    }
    fn completion_tag(&self) -> String {
        match &self.completion {
            Completion::CleanEof => "clean_eof".to_string(),
            Completion::ReadError(e) => format!("read_error({})", e),
        }
    }
    // Non-cryptographic FNV-1a-64 integrity tag over the EXACT retained bytes; it
    // binds the archived raw artifact to the record and is labeled non-crypto. It
    // is NOT a security digest.
    fn fnv1a(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in &self.bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }
    // Strict decode: invalid UTF-8 is an explicit error, never silently lossy
    // (req.5: byte-faithful diagnostics). Matching runs over this strict decode.
    fn strict_text(&self) -> Result<String, String> {
        match std::str::from_utf8(&self.bytes) {
            Ok(s) => Ok(s.to_owned()),
            Err(e) => Err(format!("invalid utf-8: {}", e)),
        }
    }
}
fn capture_reader<R: Read>(mut r: R) -> Capture {
    let mut bytes = Vec::new();
    let mut dropped: u64 = 0;
    let mut tmp = [0u8; 8192];
    loop {
        match r.read(&mut tmp) {
            Ok(0) => return Capture { bytes, dropped, completion: Completion::CleanEof },
            Ok(n) => {
                if bytes.len() < CAP {
                    let take = std::cmp::min(n, CAP - bytes.len());
                    bytes.extend_from_slice(&tmp[..take]);
                    if take < n {
                        dropped += (n - take) as u64;
                    }
                } else {
                    dropped += n as u64;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Capture { bytes, dropped, completion: Completion::ReadError(e.to_string()) },
        }
    }
}

// ---- Correction 3 (+F8): exact COMPLETE-logical-line match. EOF-LINE POLICY ----
// A match is EITHER (a) a line terminated by '\n', with an optional single
// preceding '\r' treated as a CRLF terminator and stripped; OR (b) the final
// UNTERMINATED fragment (the text after the last '\n', when the haystack does not
// end in '\n'), which is compared VERBATIM — a bare trailing '\r' there is NOT a
// terminator and is NOT stripped. This is the complete-line policy the controls
// assert (r428h_03). The two clauses below implement exactly these two cases.
fn line_exact(haystack: &str, line: &str) -> bool {
    let mut rest = haystack;
    while let Some(nl) = rest.find('\n') {
        let seg = &rest[..nl]; // terminated line: strip a CRLF '\r' only
        let seg = seg.strip_suffix('\r').unwrap_or(seg);
        if seg == line {
            return true;
        }
        rest = &rest[nl + 1..];
    }
    // `rest` is the unterminated final fragment (empty if the haystack ended in
    // '\n'): compared verbatim, no '\r' strip.
    rest == line
}

// ---- Correction 4 & helper 06: shared file-preservation verifier ----
fn preserved(path: &Path, expect: &[u8]) -> Result<(), String> {
    let md = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {}", path.display(), e))?;
    if md.file_type().is_dir() {
        return Err("path is a directory".into());
    }
    if !md.file_type().is_file() {
        return Err("path is not a regular file".into());
    }
    let b = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    if b == expect {
        Ok(())
    } else {
        Err(format!("bytes changed (len {})", b.len()))
    }
}

// ---- Correction 5 & helper 07: checked evidence persistence (round-trip) ----
// Both persist_* round-trip-verify and return the io error on failure; callers
// MUST route that error through the combined-failure policy (no `let _ =`).
fn persist_evidence(dir: &Path, name: &str, body: &str) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let p = dir.join(format!("{}.txt", name));
    fs::write(&p, body)?;
    let rb = fs::read(&p)?;
    if rb != body.as_bytes() {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "evidence round-trip mismatch"));
    }
    Ok(())
}
fn persist_raw(dir: &Path, name: &str, raw: &[u8]) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let p = dir.join(name);
    fs::write(&p, raw)?;
    let rb = fs::read(&p)?;
    if rb != raw {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "raw artifact round-trip mismatch"));
    }
    Ok(())
}

// ---- Req.1: combined-failure policy ----
// A row's failure accounting must NEVER silently drop either a primary failure
// (setup/spawn/missing-capture) or a secondary evidence-write failure. `Fail`
// carries both; `is_err()` is true if either is present. The same policy governs
// raw-artifact writes and the final metadata write.
#[derive(Debug, Default)]
struct Fail {
    primary: Option<String>,
    write: Option<String>,
}
impl Fail {
    fn is_err(&self) -> bool {
        self.primary.is_some() || self.write.is_some()
    }
    fn note_write(&mut self, r: std::io::Result<()>, what: &str) {
        if let Err(e) = r {
            // Preserve the first write failure; append subsequent ones.
            let msg = format!("{}: {}", what, e);
            self.write = Some(match self.write.take() {
                Some(prev) => format!("{}; {}", prev, msg),
                None => msg,
            });
        }
    }
    fn summary(&self) -> String {
        format!("primary={:?} write={:?}", self.primary, self.write)
    }
}

// ---- Req.2: explicit lifecycle stage (five distinguished states) ----
// NotAttempted is the pre-attempt state and is NOT recorded on an executed row;
// `allow(dead_code)` documents that the variant exists to distinguish the state
// without being constructed on executed paths (prevents a deny(warnings) break).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum Stage {
    NotAttempted,
    Attempted,
    Started,
    Reaped,
    DrainsCompleted,
}

#[derive(Debug)]
enum ExitKind {
    Natural(i32),
    Signal,
    TimedOut,
    WaitErr(String),
}

// Result of driving a child to completion. Produced by the OS path
// (Guarded::run -> source="os-observed") OR by a control (source="injected-control").
// `reaped`/`drains_joined` are OBSERVED, never assumed (F1).
struct Reaping {
    kind: ExitKind,
    reaped: bool,
    reap_evidence: String,
    drains_joined: bool,
    out: Option<Capture>,
    err: Option<Capture>,
    source: &'static str,
}

// ---- Req.2: the single attempt classification funnelled into the finalizer ----
enum Attempt {
    SetupError(String),
    SpawnError(String),
    // The child started but a reader-drain thread could not be constructed. The
    // owner cleaned up; reaped/drains_joined are OBSERVED from that cleanup.
    ReaderConstructError { reaped: bool, drains_joined: bool, err: String },
    Ran(Reaping),
}

// Outcome of attempting to START a child plus both reader-drain threads.
enum Started {
    Ok(Guarded),
    SpawnFailed(String),
    ReaderConstructFailed { reaped: bool, drains_joined: bool, err: String },
}

// A reader-drain thread is constructed with a RECOVERABLE std::thread::Builder
// (never the panicking std::thread::spawn), so a construction failure is an Err the
// caller routes through finalize_row rather than an unwinding panic. `fault` is a
// TEST-ONLY seam (always false in production) that forces a recoverable Err to
// exercise that route; it never changes production behavior.
fn spawn_reader<R: Read + Send + 'static>(r: R, fault: bool) -> std::io::Result<std::thread::JoinHandle<Capture>> {
    if fault {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "injected reader-construction fault"));
    }
    std::thread::Builder::new().spawn(move || capture_reader(r))
}

// ---- Correction 2 (+F1/F2): owned child + both drains, OBSERVED reap, non-panicking cleanup ----
#[derive(Debug, Default)]
struct Cleanup {
    reaped: bool,
    drains_joined: bool,
}
struct Guarded {
    child: Option<Child>,
    out: Option<std::thread::JoinHandle<Capture>>,
    err: Option<std::thread::JoinHandle<Capture>>,
    state: Arc<Mutex<Cleanup>>,
}
impl Guarded {
    // F2: the owner is constructed around the child BEFORE either fallible reader
    // thread is constructed, so a construction failure is cleaned up by the owner
    // (collapse) — the child is never leaked as a bare std::process::Child. Reader
    // construction uses the RECOVERABLE spawn_reader (thread::Builder), so a failure
    // is an Err the caller routes through finalize_row (Req.2), not an escaping panic.
    // `reader_fault` is a test-only seam (None in production).
    fn start(mut cmd: Command, state: Arc<Mutex<Cleanup>>, reader_fault: Option<usize>) -> Started {
        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Started::SpawnFailed(e.to_string()),
        };
        let o = child.stdout.take().unwrap();
        let e = child.stderr.take().unwrap();
        let mut g = Guarded { child: Some(child), out: None, err: None, state };
        match spawn_reader(o, reader_fault == Some(0)) {
            Ok(h) => g.out = Some(h),
            Err(err) => return g.collapse(format!("reader0 construct: {}", err)),
        }
        match spawn_reader(e, reader_fault == Some(1)) {
            Ok(h) => g.err = Some(h),
            Err(err) => return g.collapse(format!("reader1 construct: {}", err)),
        }
        Started::Ok(g)
    }
    // Clean up a partially-constructed owner (child started; 0 or 1 drains) and report
    // OBSERVED cleanup state. "drains_joined" here means every drain that WAS
    // constructed joined cleanly.
    fn collapse(&mut self, err: String) -> Started {
        let mut reaped = false;
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            reaped = c.wait().is_ok();
        }
        let mut joined = true;
        if let Some(h) = self.out.take() {
            if h.join().is_err() {
                joined = false;
            }
        }
        if let Some(h) = self.err.take() {
            if h.join().is_err() {
                joined = false;
            }
        }
        if let Ok(mut s) = self.state.lock() {
            s.reaped = reaped;
            s.drains_joined = joined;
        }
        Started::ReaderConstructFailed { reaped, drains_joined: joined, err }
    }
    // Drive to deadline; kill+reap on timeout; join both drains; record OBSERVED state.
    fn run(mut self, deadline: Instant) -> Reaping {
        let mut child = self.child.take().unwrap();
        let reaped;
        let reap_evidence;
        let kind = loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    reaped = true; // an observed exit IS a successful reap
                    reap_evidence = format!("natural try_wait Ok(Some): code={:?}", st.code());
                    break match st.code() {
                        Some(c) => ExitKind::Natural(c),
                        None => ExitKind::Signal,
                    };
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let killed = child.kill();
                        let waited = child.wait();
                        reaped = waited.is_ok();
                        reap_evidence = format!("timeout kill_ok={} wait_ok={}", killed.is_ok(), waited.is_ok());
                        break ExitKind::TimedOut;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let killed = child.kill();
                    let waited = child.wait();
                    reaped = waited.is_ok();
                    reap_evidence = format!("waiterr={} kill_ok={} wait_ok={}", e, killed.is_ok(), waited.is_ok());
                    break ExitKind::WaitErr(e.to_string());
                }
            }
        };
        let oc = self.out.take().and_then(|h| h.join().ok());
        let ec = self.err.take().and_then(|h| h.join().ok());
        let drains_joined = oc.is_some() && ec.is_some();
        if let Ok(mut s) = self.state.lock() {
            s.reaped = reaped;
            s.drains_joined = drains_joined;
        }
        Reaping { kind, reaped, reap_evidence, drains_joined, out: oc, err: ec, source: "os-observed" }
    }
}
impl Drop for Guarded {
    fn drop(&mut self) {
        // Non-panicking safety-net; records the OBSERVED wait result (F1).
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let waited = c.wait();
            if let Ok(mut s) = self.state.lock() {
                s.reaped = waited.is_ok();
            }
        }
        let mut joined = true;
        if let Some(h) = self.out.take() {
            if h.join().is_err() {
                joined = false;
            }
        }
        if let Some(h) = self.err.take() {
            if h.join().is_err() {
                joined = false;
            }
        }
        if let Ok(mut s) = self.state.lock() {
            if self.child.is_none() {
                s.drains_joined = joined;
            }
        }
    }
}

fn evdir() -> Option<PathBuf> {
    std::env::var("R428_H_EVIDENCE_DIR").ok().map(PathBuf::from)
}

// ---- Req.2: structured row outcome returned by the single finalizer ----
struct RowOutcome {
    stage: Stage,
    started: bool,
    code: Option<i32>,
    reaped: bool,
    drains_joined: bool,
    out_missing: bool,
    err_missing: bool,
    out_accepted: bool,
    err_accepted: bool,
    stderr_strict: Result<String, String>,
}

// ---- Req.1+2+3: the ONE finalization path. Called AFTER owned cleanup for every
// attempt classification. Writes CHECKED raw artifacts and a CHECKED final record,
// routing every write through the combined-failure policy so neither a primary
// failure nor a secondary evidence-write failure is dropped. Returns the structured
// outcome plus the accumulated Fail; the caller asserts on these (controls can call
// this directly to exercise the real finalizer without aborting). ----
fn finalize_row(
    ev: &Option<PathBuf>,
    id: &str,
    fixture: &str,
    args: &[String],
    d_state: &str,
    attempt: Attempt,
) -> (RowOutcome, Fail) {
    let mut fail = Fail::default();
    let (stage, started, code, reaped, drains_joined, out, err, meta_tail) = match attempt {
        Attempt::SetupError(e) => {
            fail.primary = Some(format!("setup_error: {}", e));
            (Stage::Attempted, false, None, false, false, None, None,
             format!("stage=Attempted\nstarted=false\noutcome=setup_error\nerror={}\n", e))
        }
        Attempt::SpawnError(e) => {
            fail.primary = Some(format!("spawn_error: {}", e));
            (Stage::Attempted, false, None, false, false, None, None,
             format!("stage=Attempted\nstarted=false\noutcome=spawn_error\nerror={}\n", e))
        }
        Attempt::ReaderConstructError { reaped, drains_joined, err } => {
            // Req.2: the child DID start, then a reader drain failed to construct and
            // the owner cleaned up. Record started=true with the OBSERVED reaped/drains
            // from collapse; captures are lost (None). Stage is Reaped if the started
            // child was reaped, else Started — never DrainsCompleted (both drains did
            // not run to EOF).
            fail.primary = Some(format!("reader_construct_error: {}", err));
            let stage = if reaped { Stage::Reaped } else { Stage::Started };
            (stage, true, None, reaped, drains_joined, None, None,
             format!("stage={:?}\nstarted=true\noutcome=reader_construct_error\nreaped={}\ndrains_joined={}\nerror={}\n",
                stage, reaped, drains_joined, err))
        }
        Attempt::Ran(r) => {
            let code = match r.kind {
                ExitKind::Natural(c) => Some(c),
                _ => None,
            };
            let stage = if r.drains_joined {
                Stage::DrainsCompleted
            } else if r.reaped {
                Stage::Reaped
            } else {
                Stage::Started
            };
            let tail = format!(
                "stage={:?}\nstarted=true\nexit_kind={:?}\nreaped={}\nreap_evidence={}\ndrains_joined={}\nreaping_source={}\n",
                stage, r.kind, r.reaped, r.reap_evidence, r.drains_joined, r.source);
            (stage, true, code, r.reaped, r.drains_joined, r.out, r.err, tail)
        }
    };

    let out_missing = started && out.is_none();
    let err_missing = started && err.is_none();
    let out_accepted = out.as_ref().map(|c| c.accepted()).unwrap_or(false);
    let err_accepted = err.as_ref().map(|c| c.accepted()).unwrap_or(false);
    let stderr_strict = match err.as_ref() {
        Some(c) => c.strict_text(),
        None => Err("stderr capture missing".to_string()),
    };

    // Req.1 (missing-capture primary accounting): a started row with a missing stdout
    // or stderr capture is a PRIMARY failure, recorded BEFORE any evidence write so a
    // simultaneous final-record write failure cannot mask it. Preserve any existing
    // primary cause (e.g. reader_construct_error); never overwrite it. out_missing /
    // err_missing already require started==true, so a started=false setup/spawn row can
    // never acquire a missing-capture cause.
    if out_missing || err_missing {
        let which = match (out_missing, err_missing) {
            (true, true) => "stdout+stderr",
            (true, false) => "stdout",
            (false, true) => "stderr",
            (false, false) => unreachable!(),
        };
        let cause = format!("missing_capture: {}", which);
        fail.primary = Some(match fail.primary.take() {
            Some(prev) => format!("{}; {}", prev, cause),
            None => cause,
        });
    }

    // Checked raw-artifact writes (when present), routed through the policy.
    if let Some(dir) = ev {
        if let Some(c0) = out.as_ref() {
            fail.note_write(persist_raw(dir, &format!("{}.stdout.bin", id), &c0.bytes), "stdout.bin");
        }
        if let Some(c1) = err.as_ref() {
            fail.note_write(persist_raw(dir, &format!("{}.stderr.bin", id), &c1.bytes), "stderr.bin");
        }
        let fmt_stream = |cap: &Option<Capture>| -> String {
            match cap {
                None => "MISSING(drain/thread failure or not captured)".to_string(),
                Some(x) => format!(
                    "len={} dropped={} accepted={} completion={} fnv1a64={:016x} strict_utf8={}",
                    x.bytes.len(), x.dropped, x.accepted(), x.completion_tag(), x.fnv1a(), x.strict_text().is_ok()),
            }
        };
        let body = format!(
            "id={}\nfixture={}\n{}out_missing={} err_missing={}\nstdout: {}\nstderr: {}\nD_state={}\nargv={:?}\n",
            id, fixture, meta_tail, out_missing, err_missing, fmt_stream(&out), fmt_stream(&err), d_state, args);
        fail.note_write(persist_evidence(dir, id, &body), "final_record");
    }

    (
        RowOutcome {
            stage, started, code, reaped, drains_joined,
            out_missing, err_missing, out_accepted, err_accepted,
            stderr_strict,
        },
        fail,
    )
}

struct Case {
    id: &'static str,
    argv: &'static [&'static str],
    fixture: &'static str,
    exact_line: Option<&'static str>,
    required: &'static [&'static str],
    ordered: &'static [&'static str],
    forbidden: &'static [&'static str],
    d_bytes_unchanged: bool,
    d_remains_absent: bool,
    fixture_assert_absent_d: bool,
}

// Req.2: a setup failure is ROUTED through the single finalizer (an explicit
// Attempt::SetupError row written to the retained root) before the panic — no bare
// unwrap on any setup step. Returns `!`.
fn fail_setup(ev: &Option<PathBuf>, id: &str, fixture: &str, msg: String) -> ! {
    let (_o, f) = finalize_row(ev, id, fixture, &[], "n/a", Attempt::SetupError(msg));
    panic!("{}: setup failed; {}", id, f.summary());
}

fn run_case(c: &Case) {
    let ev = evdir();
    // Req.2: record `attempted` BEFORE any fallible setup, so a setup panic never
    // leaves a row without an attempt record and never infers a start. Uses the
    // unsubstituted argv template (paths are not yet available).
    if let Some(ref dir) = ev {
        let mut pre = Fail::default();
        pre.note_write(
            persist_evidence(dir, &format!("{}_start", c.id),
                &format!("id={}\nstage=Attempted\nattempted=true\nfixture={}\nargv_template={:?}\n", c.id, c.fixture, c.argv)),
            "start_record");
        assert!(!pre.is_err(), "{}: start-record evidence write failed; {}", c.id, pre.summary());
    }
    // Req.2: EVERY setup fallibility — tempdir, dir creation, fixture provisioning and
    // the destination lock — is routed through fail_setup -> finalize_row; none is a
    // bare unwrap. The success-path fixture semantics are unchanged.
    let root = match tempfile::tempdir() {
        Ok(r) => r,
        Err(e) => fail_setup(&ev, c.id, c.fixture, format!("tempdir: {}", e)),
    };
    let rp = root.path();
    let d = rp.join("destination");
    let s = rp.join("snapshot");
    let k = rp.join("reload-check");
    let j = rp.join("peer-candidate");
    let a = rp.join("reload-apply");
    let g = rp.join("genesis");
    let q = rp.join("signer-keystore");
    let home = rp.join("home");
    let cwd = rp.join("run");
    if let Err(e) = fs::create_dir(&home) {
        fail_setup(&ev, c.id, c.fixture, format!("create_dir home: {}", e));
    }
    if let Err(e) = fs::create_dir(&cwd) {
        fail_setup(&ev, c.id, c.fixture, format!("create_dir run: {}", e));
    }

    let _held = match c.fixture {
        "regular_file_D" => {
            if let Err(e) = fs::write(&d, SYNTH) {
                fail_setup(&ev, c.id, c.fixture, format!("write D: {}", e));
            }
            None
        }
        "held_lock_D" => {
            if let Err(e) = fs::create_dir(&d) {
                fail_setup(&ev, c.id, c.fixture, format!("create_dir D: {}", e));
            }
            match acquire_destination_lock(&d) {
                Ok(l) => Some(l),
                Err(e) => fail_setup(&ev, c.id, c.fixture, format!("acquire_destination_lock: {}", e)),
            }
        }
        "absent_D" | "absent_D_G_Q" | "absent_G" | "no_data_dir" => None,
        other => panic!("{}: unknown fixture {}", c.id, other),
    };

    let subst = |t: &str| -> String {
        t.replace("{D}", d.to_str().unwrap())
            .replace("{S}", s.to_str().unwrap())
            .replace("{K}", k.to_str().unwrap())
            .replace("{J}", j.to_str().unwrap())
            .replace("{A}", a.to_str().unwrap())
            .replace("{G}", g.to_str().unwrap())
            .replace("{Q}", q.to_str().unwrap())
    };
    let args: Vec<String> = c.argv.iter().map(|t| subst(t)).collect();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_qbind-node"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("TMPDIR", rp)
        .current_dir(&cwd)
        .args(&args);
    let state = Arc::new(Mutex::new(Cleanup::default()));
    // Req.2: child-spawn error, reader-construction failure, and the run outcome ALL
    // funnel into the one finalizer after owned cleanup (run() consumes the owner;
    // collapse() cleans a construction failure; Drop covers the catch_unwind path).
    // Production passes reader_fault=None.
    let attempt = match Guarded::start(cmd, state, None) {
        Started::Ok(gd) => Attempt::Ran(gd.run(Instant::now() + DEADLINE)),
        Started::SpawnFailed(e) => Attempt::SpawnError(e),
        Started::ReaderConstructFailed { reaped, drains_joined, err } =>
            Attempt::ReaderConstructError { reaped, drains_joined, err },
    };

    let d_state = if c.fixture == "no_data_dir" {
        "n/a".to_string()
    } else if !d.exists() {
        "absent".to_string()
    } else if d.is_dir() {
        "dir".to_string()
    } else {
        format!("file(preserved={})", preserved(&d, SYNTH).is_ok())
    };
    drop(_held);

    let (row, fail) = finalize_row(&ev, c.id, c.fixture, &args, &d_state, attempt);
    // Req.1: a primary failure or a secondary evidence-write failure fails the row
    // explicitly, with both surfaced — never silently accepted.
    assert!(!fail.is_err(), "{}: row finalization failure; {}", c.id, fail.summary());
    // Req.2: cleanup must be observed-complete before any acceptance.
    assert!(row.reaped && row.drains_joined, "{}: child/drain cleanup incomplete (stage={:?})", c.id, row.stage);
    assert!(row.started && !row.out_missing && !row.err_missing, "{}: capture missing (started={} out_missing={} err_missing={})", c.id, row.started, row.out_missing, row.err_missing);
    assert!(row.out_accepted, "{}: stdout capture not accepted", c.id);
    assert!(row.err_accepted, "{}: stderr capture not accepted", c.id);
    // F4/req.5: diagnostics matched over the STRICT decode; invalid UTF-8 fails here.
    let stderr = match &row.stderr_strict {
        Ok(s) => s.clone(),
        Err(e) => panic!("{}: stderr not strict UTF-8 ({}); byte diagnostics unverifiable", c.id, e),
    };
    assert_eq!(row.code, Some(1), "{}: expected natural exit 1, got code {:?} (stage {:?})", c.id, row.code, row.stage);
    if let Some(x) = c.exact_line {
        assert!(line_exact(&stderr, x), "{}: exact_line not present as a complete stderr line", c.id);
    }
    for m in c.required {
        assert!(stderr.contains(m), "{}: missing required marker: {}", c.id, m);
    }
    let mut pos = 0usize;
    for m in c.ordered {
        match stderr[pos..].find(m) {
            Some(i) => pos += i + m.len(),
            None => panic!("{}: missing ordered marker (or out of order): {}", c.id, m),
        }
    }
    for m in c.forbidden {
        assert!(!stderr.contains(m), "{}: forbidden marker present: {}", c.id, m);
    }
    if c.d_bytes_unchanged {
        preserved(&d, SYNTH).unwrap_or_else(|e| panic!("{}: D not preserved: {}", c.id, e));
    }
    if c.d_remains_absent {
        assert!(!d.exists(), "{}: D must remain absent", c.id);
    }
    if c.fixture_assert_absent_d {
        assert!(!d.exists(), "{}: absent_D fixture — D present after candidate run", c.id);
    }
}

#[test]
fn r428_m01_print_hash() {
    run_case(&Case {
        id: "M01",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--print-genesis-hash"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): print-hash."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m02_restore() {
    run_case(&Case {
        id: "M02",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--restore-from-snapshot", "{S}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): restore."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m03_069() {
    run_case(&Case {
        id: "M03",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 069."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m04_077_path() {
    run_case(&Case {
        id: "M04",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-check", "{J}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 077 (partial: path-only)."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m05_077_enabled() {
    run_case(&Case {
        id: "M05",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 077 (partial: enable-only)."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m06_077_complete() {
    run_case(&Case {
        id: "M06",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 077."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m07_073_path() {
    run_case(&Case {
        id: "M07",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-path", "{A}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 073 (partial: path-only)."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m08_073_enabled() {
    run_case(&Case {
        id: "M08",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 073 (partial: enable-only)."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m09_073_complete() {
    run_case(&Case {
        id: "M09",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-path", "{A}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): Run 073."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m10_two_classes() {
    run_case(&Case {
        id: "M10",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--print-genesis-hash", "--restore-from-snapshot", "{S}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=2, multi_class=true): print-hash, restore."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m11_five_classes() {
    run_case(&Case {
        id: "M11",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--print-genesis-hash", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=5, multi_class=true): print-hash, restore, Run 069, Run 077 (partial: path-only), Run 073 (partial: enable-only)."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m12_bare_mainnet_reset() {
    run_case(&Case {
        id: "M12",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"authority-state-reset requires --data-dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m13_devnet_mixed_reset() {
    run_case(&Case {
        id: "M13",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"authority-state-reset requires --data-dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m14_testnet_mixed_reset() {
    run_case(&Case {
        id: "M14",
        argv: &["--env", "testnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"authority-state-reset requires --data-dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m15_run217_priority() {
    run_case(&Case {
        id: "M15",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash", "--p2p-trust-bundle-governance-execution-policy", "invalid-policy"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"[binary] Run 217: FATAL: invalid governance-execution policy selector"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m16_run147_priority() {
    run_case(&Case {
        id: "M16",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash", "--p2p-trust-bundle-peer-candidate-staging-enabled"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"[binary] Run 147: FATAL"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m17_run149_priority() {
    run_case(&Case {
        id: "M17",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash", "--p2p-trust-bundle-peer-candidate-apply-enabled"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"[binary] Run 149: FATAL"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m18_run151_priority() {
    run_case(&Case {
        id: "M18",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--print-genesis-hash", "--p2p-trust-bundle-peer-candidate-drain-once"],
        fixture: "no_data_dir",
        exact_line: None,
        required: &[r#"[binary] Run 151: FATAL"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_m19_run180_composition() {
    run_case(&Case {
        id: "M19",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--authority-state-reset", "--data-dir", "{D}", "--print-genesis-hash", "--p2p-trust-bundle-onchain-governance-fixture-allowed"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[],
        ordered: &[r#"[run-180] hidden DevNet/TestNet OnChainGovernance fixture-proof policy ARMED"#, r#"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects (class_count=1, multi_class=false): print-hash."#],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c01_mainnet_profile_admitted() {
    run_case(&Case {
        id: "C01",
        argv: &["--profile", "mainnet", "--data-dir", "{D}", "--signer-keystore-path", "{Q}", "--genesis-path", "{G}", "--expect-genesis-hash", "0x0000000000000000000000000000000000000000000000000000000000000000"],
        fixture: "absent_D_G_Q",
        exact_line: None,
        required: &[],
        ordered: &[r#"[T185] MainNet invariants validated successfully."#, r#"[run-424] FATAL: resolved MainNet refused at the ordinary-startup boundary before boot-genesis verification."#],
        forbidden: &[r#"[run-102]"#],
        d_bytes_unchanged: false,
        d_remains_absent: true,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c02_t185_preemption() {
    run_case(&Case {
        id: "C02",
        argv: &["--profile", "mainnet", "--data-dir", "{D}", "--signer-keystore-path", "{Q}", "--genesis-path", "{G}"],
        fixture: "absent_D_G_Q",
        exact_line: None,
        required: &[r#"[T185] ERROR: MainNet configuration validation failed!"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c03_mainnet_localmesh() {
    run_case(&Case {
        id: "C03",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--genesis-path", "{G}"],
        fixture: "absent_D_G_Q",
        exact_line: Some(r#"[run-424] FATAL: resolved MainNet refused at the ordinary-startup boundary before boot-genesis verification."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[run-102]"#],
        d_bytes_unchanged: false,
        d_remains_absent: true,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c04_mainnet_p2p_overlap() {
    run_case(&Case {
        id: "C04",
        argv: &["--env", "mainnet", "--network-mode", "p2p", "--enable-p2p", "--data-dir", "{D}", "--genesis-path", "{G}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "absent_D_G_Q",
        exact_line: Some(r#"[run-424] FATAL: resolved MainNet refused at the ordinary-startup boundary before boot-genesis verification."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[run-102]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: false,
        d_remains_absent: true,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c05_print_hash_no_path() {
    run_case(&Case {
        id: "C05",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--print-genesis-hash"],
        fixture: "no_data_dir",
        exact_line: Some(r#"[run-102] FATAL: --print-genesis-hash requires --genesis-path to be set so the canonical Run 101 hash can be computed over the parsed genesis config. No embedded fallback. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_102.md §Scenario 1."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_c06_print_hash_absent_path() {
    run_case(&Case {
        id: "C06",
        argv: &["--env", "mainnet", "--network-mode", "local-mesh", "--print-genesis-hash", "--genesis-path", "{G}"],
        fixture: "absent_G",
        exact_line: None,
        required: &[r#"[run-102] FATAL: --print-genesis-hash failed:"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o01_069_absent_d() {
    run_case(&Case {
        id: "O01",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-check. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o02_069_regular_file_d() {
    run_case(&Case {
        id: "O02",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-check. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o03_069_held_lock_d() {
    run_case(&Case {
        id: "O03",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-check. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o04_077_path_absent_d() {
    run_case(&Case {
        id: "O04",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o05_077_path_regular_file_d() {
    run_case(&Case {
        id: "O05",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o06_077_path_held_lock_d() {
    run_case(&Case {
        id: "O06",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o07_077_enabled_absent_d() {
    run_case(&Case {
        id: "O07",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o08_077_enabled_regular_file_d() {
    run_case(&Case {
        id: "O08",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o09_077_enabled_held_lock_d() {
    run_case(&Case {
        id: "O09",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o10_077_complete_absent_d() {
    run_case(&Case {
        id: "O10",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o11_077_complete_regular_file_d() {
    run_case(&Case {
        id: "O11",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o12_077_complete_held_lock_d() {
    run_case(&Case {
        id: "O12",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-peer-candidate-check / --p2p-trust-bundle-peer-candidate-validation-enabled (Run 077 hook). These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o13_073_path_absent_d() {
    run_case(&Case {
        id: "O13",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o14_073_path_regular_file_d() {
    run_case(&Case {
        id: "O14",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o15_073_path_held_lock_d() {
    run_case(&Case {
        id: "O15",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o16_073_enabled_absent_d() {
    run_case(&Case {
        id: "O16",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o17_073_enabled_regular_file_d() {
    run_case(&Case {
        id: "O17",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o18_073_enabled_held_lock_d() {
    run_case(&Case {
        id: "O18",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o19_073_complete_absent_d() {
    run_case(&Case {
        id: "O19",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "absent_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path, --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: true,
    });
}

#[test]
fn r428_o20_073_complete_regular_file_d() {
    run_case(&Case {
        id: "O20",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path, --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o21_073_complete_held_lock_d() {
    run_case(&Case {
        id: "O21",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-apply-path", "{A}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "held_lock_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-apply-path, --p2p-trust-bundle-reload-apply-enabled. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[r#"[binary] Run 422 D7-D8: acquired"#],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o22_testnet_parity() {
    run_case(&Case {
        id: "O22",
        argv: &["--env", "testnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "regular_file_D",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-check. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_o23_no_data_dir() {
    run_case(&Case {
        id: "O23",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--restore-from-snapshot", "{S}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "no_data_dir",
        exact_line: Some(r#"[binary] FATAL: refused by Run 422 D7-D5: --restore-from-snapshot is unsupported in combination with the CLI validation/apply exit mode(s): --p2p-trust-bundle-reload-check. These modes open the canonical <data_dir>/consensus storage themselves and exit before normal startup; combining them with a restore would run the account-state materialization and audit-marker writes before the CLI command executes or rejects its arguments. Refusing the whole invocation BEFORE any storage open, account-state materialization, or restore-marker write. Run the restore and the CLI command as separate invocations. See docs/devnet/QBIND_DEVNET_EVIDENCE_RUN_422_D7.md."#),
        required: &[],
        ordered: &[],
        forbidden: &[],
        d_bytes_unchanged: false,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n01_069_no_restore() {
    run_case(&Case {
        id: "N01",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-reload-check", "{K}"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n02_077_path_no_restore() {
    run_case(&Case {
        id: "N02",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-check", "{J}"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n03_077_enabled_no_restore() {
    run_case(&Case {
        id: "N03",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n04_077_complete_no_restore() {
    run_case(&Case {
        id: "N04",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-peer-candidate-check", "{J}", "--p2p-trust-bundle-peer-candidate-validation-enabled"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n05_073_path_no_restore() {
    run_case(&Case {
        id: "N05",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-path", "{A}"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n06_073_enabled_no_restore() {
    run_case(&Case {
        id: "N06",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

#[test]
fn r428_n07_073_complete_no_restore() {
    run_case(&Case {
        id: "N07",
        argv: &["--env", "devnet", "--network-mode", "local-mesh", "--data-dir", "{D}", "--p2p-trust-bundle-reload-apply-path", "{A}", "--p2p-trust-bundle-reload-apply-enabled"],
        fixture: "regular_file_D",
        exact_line: None,
        required: &[r#"[binary] FATAL: Run 422 D7-D8 could not create data_dir"#],
        ordered: &[],
        forbidden: &[r#"[run-424]"#, r#"[binary] FATAL: refused by Run 422 D7-D5"#],
        d_bytes_unchanged: true,
        d_remains_absent: false,
        fixture_assert_absent_d: false,
    });
}

// ====================== R428-B1H harness-primitive + fault-injection controls ======================
// Every control runs inside run_helper(), which RETAINS the control's outcome — pass OR
// fail, including a setup panic inside the body — to the retained evidence root
// (R428_H_EVIDENCE_DIR/helpers) BEFORE final reporting, and surfaces any failure to
// retain while preserving the original outcome (Req.1/Req.3). This is the smallest shared
// failure path; it replaces per-helper "record-then-assert" bodies that could not retain a
// pre-record setup panic.
//
// Synthetic process accounting (all UNAPPROVED):
//   r428h_04  — 1 successful system-sleep child   (ACTUAL OS evidence: timeout+reap)
//   r428h_05  — 1 successful system-sleep child   (ACTUAL OS evidence: unwind cleanup)
//   r428h_11  — 1 successful system-sleep child + an INJECTED recoverable reader-
//               construction fault driving the REAL Guarded::start->collapse cleanup and
//               the REAL finalize_row ReaderConstructError route (ACTUAL OS child; the
//               construction fault is an injected-interface result, labeled).
//   r428h_09  — 1 FAILED Command::spawn (/nonexistent): starts ZERO code, consumes one
//               spawn attempt; its real io::Error is fed into the REAL finalize_row.
//   r428h_08/10 — NO process; INJECTED Attempt/Reaping fed into the REAL finalize_row.
// Totals: 11 helpers; FOUR synthetic launch attempts = 3 successful sleep children
// (04/05/11) + 1 failed spawn (09). This is +1 successful child vs the prior B1H figure
// (two children) because r428h_11 now exercises the REAL reader-construction route with a
// real child instead of an injected missing-capture Reaping. QBIND guard attempts are
// separate. A deterministic std wait() error (r428h_10) has no safe forcing path and is
// modelled as an injected Reaping (labeled), still driving the common finalizer.

fn sleep_bin() -> PathBuf {
    if let Ok(p) = std::env::var("R428_H_SLEEP") {
        return PathBuf::from(p);
    }
    for c in ["/usr/bin/sleep", "/bin/sleep"] {
        if Path::new(c).exists() {
            return PathBuf::from(c);
        }
    }
    panic!("no provisioned system sleep executable");
}

fn panic_message(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_string()
    }
}

// Req.1/Req.3: run a control body, RETAIN its outcome (pass OR fail) to the retained
// root before reporting, surface any retention-write failure, then propagate the
// original outcome. The body returns an observations string on success and panics on
// failure; a setup panic inside the body is caught and recorded as a FAILURE outcome.
fn run_helper<F: FnOnce() -> String>(name: &str, body: F) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
    let rec = match &outcome {
        Ok(obs) => format!("name={}\nresult=pass\n{}\n", name, obs),
        Err(p) => format!("name={}\nresult=FAIL\npanic={}\n", name, panic_message(p)),
    };
    let retain = match evdir() {
        Some(dir) => persist_evidence(&dir.join("helpers"), name, &rec),
        None => Ok(()),
    };
    match (outcome, retain) {
        (Ok(_), Ok(())) => {}
        (Ok(_), Err(e)) => panic!("{}: helper passed but retained-outcome write FAILED: {}", name, e),
        (Err(p), Ok(())) => std::panic::resume_unwind(p),
        (Err(p), Err(e)) => {
            // Preserve the original failure AND surface the retention-write failure
            // through the outer command record (stderr) — neither is dropped.
            eprintln!("{}: helper FAILED and retained-outcome write ALSO failed: {}", name, e);
            std::panic::resume_unwind(p);
        }
    }
}

enum SeqItem {
    Data(Vec<u8>),
    Err(std::io::ErrorKind),
}
struct SeqReader {
    items: Vec<SeqItem>,
    idx: usize,
    off: usize,
}
impl SeqReader {
    fn new(items: Vec<SeqItem>) -> Self {
        SeqReader { items, idx: 0, off: 0 }
    }
}
impl Read for SeqReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.idx >= self.items.len() {
                return Ok(0);
            }
            match &self.items[self.idx] {
                SeqItem::Err(k) => {
                    let k = *k;
                    self.idx += 1;
                    self.off = 0;
                    return Err(std::io::Error::new(k, "synthetic"));
                }
                SeqItem::Data(d) => {
                    if self.off >= d.len() {
                        self.idx += 1;
                        self.off = 0;
                        continue;
                    }
                    let n = std::cmp::min(buf.len(), d.len() - self.off);
                    buf[..n].copy_from_slice(&d[self.off..self.off + n]);
                    self.off += n;
                    return Ok(n);
                }
            }
        }
    }
}

#[test]
fn r428h_01_capture_read_error() {
    run_helper("r428h_01", || {
        let a = capture_reader(SeqReader::new(vec![SeqItem::Data(b"hello\n".to_vec())]));
        let b = capture_reader(SeqReader::new(vec![
            SeqItem::Err(std::io::ErrorKind::Interrupted),
            SeqItem::Data(b"data\n".to_vec()),
        ]));
        let matching = b"[binary] FATAL: refused by Run 422 D7-D5: partial".to_vec();
        let c = capture_reader(SeqReader::new(vec![
            SeqItem::Data(matching),
            SeqItem::Err(std::io::ErrorKind::Other),
        ]));
        let abnormal = Capture { bytes: b"x".to_vec(), dropped: 0, completion: Completion::ReadError("x".into()) };
        assert!(a.accepted() && a.dropped == 0, "clean EOF must be accepted");
        assert!(b.accepted() && b.strict_text().unwrap() == "data\n", "interrupted-then-data must complete and accept");
        assert!(matches!(c.completion, Completion::ReadError(_)), "hard read error must be recorded");
        assert!(!c.accepted(), "a capture ending in a read error must NOT be accepted");
        assert!(c.strict_text().unwrap().contains("Run 422 D7-D5"), "retained prefix present yet still rejected");
        assert!(!abnormal.accepted(), "explicit abnormal status cannot pass acceptance");
        format!("clean={} interrupted={} harderr_accept={} abnormal_accept={}", a.accepted(), b.accepted(), c.accepted(), abnormal.accepted())
    });
}

#[test]
fn r428h_02_capture_overflow() {
    run_helper("r428h_02", || {
        let matching = b"[run-424] FATAL: MainNet mixed authority-state-reset refused before destination effects".to_vec();
        let second = CAP + 500 - matching.len();
        let c = capture_reader(SeqReader::new(vec![
            SeqItem::Data(matching),
            SeqItem::Data(vec![b'x'; second]),
        ]));
        assert_eq!(c.bytes.len(), CAP, "retained must equal CAP exactly");
        assert_eq!(c.dropped, 500, "dropped must equal the exact overflow beyond CAP");
        assert!(matches!(c.completion, Completion::CleanEof), "reader reached EOF");
        assert!(!c.accepted(), "overflowed capture must NOT be accepted despite clean EOF");
        assert!(c.strict_text().unwrap().contains("MainNet mixed authority-state-reset"), "matching prefix retained but capture rejected");
        format!("retained={} dropped={} completion={} accepted={}", c.bytes.len(), c.dropped, c.completion_tag(), c.accepted())
    });
}

#[test]
fn r428h_03_exact_line() {
    run_helper("r428h_03", || {
        let target = "[run-424] FATAL: exact target line.";
        let lf = line_exact(&format!("pre\n{}\npost", target), target);
        let crlf = line_exact(&format!("pre\r\n{}\r\npost", target), target);
        let prefixed = line_exact(&format!("XX{}", target), target);
        let suffixed = line_exact(&format!("{}XX", target), target);
        let embedded = line_exact(&format!("a {} b", target), target);
        let bare_cr_unterminated = line_exact(&format!("{}\r", target), target);
        let lf_terminated_final = line_exact(&format!("{}\n", target), target);
        assert!(lf && crlf, "terminated LF/CRLF lines accepted");
        assert!(!prefixed && !suffixed && !embedded, "prefixed/suffixed/embedded rejected");
        assert!(!bare_cr_unterminated, "bare-CR unterminated final fragment is not a CRLF line (F8)");
        assert!(lf_terminated_final, "LF-terminated final line accepted");
        let partial = "Run 077 (partial: path-only)";
        assert!(format!("...{}...", partial).contains(partial), "intentionally-partial marker stays substring");
        format!("lf={} crlf={} bare_cr={} lf_final={}", lf, crlf, bare_cr_unterminated, lf_terminated_final)
    });
}

#[test]
fn r428h_04_timeout_cleanup() {
    run_helper("r428h_04", || {
        // ACTUAL OS evidence: 1 successful system-sleep child, forced timeout.
        let sleep = sleep_bin();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cmd = Command::new(&sleep);
        cmd.arg("30")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .current_dir(dir.path());
        let state = Arc::new(Mutex::new(Cleanup::default()));
        let r = match Guarded::start(cmd, state, None) {
            Started::Ok(g) => g.run(Instant::now() + Duration::from_millis(250)),
            other => panic!("expected Started::Ok, got a different variant: {}", started_tag(&other)),
        };
        assert!(matches!(r.kind, ExitKind::TimedOut), "forced 250ms deadline must time out sleep 30 (got {:?})", r.kind);
        assert!(r.reaped, "timed-out child must be reaped");
        assert!(r.drains_joined, "both drains must join");
        assert!(r.reap_evidence.contains("wait_ok=true"), "reap must be an observed wait success ({})", r.reap_evidence);
        format!("kind={:?} reaped={} drains_joined={} reap_evidence=[{}]", r.kind, r.reaped, r.drains_joined, r.reap_evidence)
    });
}

#[test]
fn r428h_05_unwind_cleanup() {
    run_helper("r428h_05", || {
        // ACTUAL OS evidence: 1 successful system-sleep child, cleaned up on caught unwind.
        let sleep = sleep_bin();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = Arc::new(Mutex::new(Cleanup::default()));
        let st2 = state.clone();
        let sp = sleep.clone();
        let dp = dir.path().to_path_buf();
        let caught = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let mut cmd = Command::new(&sp);
            cmd.arg("30")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &dp)
                .env("TMPDIR", &dp)
                .current_dir(&dp);
            let _g = match Guarded::start(cmd, st2, None) {
                Started::Ok(g) => g,
                _ => panic!("spawn sleep failed in unwind control"),
            };
            panic!("r428h_05 induced caught unwind after child+drain ownership");
        }));
        let s = state.lock().unwrap();
        assert!(caught.is_err(), "the induced unwind must be caught");
        assert!(s.reaped, "child reaped during non-panicking unwind cleanup (observed wait)");
        assert!(s.drains_joined, "both drains joined during unwind cleanup");
        format!("caught={} reaped={} drains_joined={}", caught.is_err(), s.reaped, s.drains_joined)
    });
}

#[test]
fn r428h_06_file_preservation() {
    run_helper("r428h_06", || {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("d");
        fs::write(&f, SYNTH).expect("write");
        let exact = preserved(&f, SYNTH).is_ok();
        fs::write(&f, b"mutated bytes").expect("write");
        let mutated = preserved(&f, SYNTH).is_err();
        fs::remove_file(&f).expect("rm");
        let removed = preserved(&f, SYNTH).is_err();
        fs::create_dir(&f).expect("mkdir");
        let as_dir = preserved(&f, SYNTH).is_err();
        assert!(exact, "exact synthetic bytes accepted");
        assert!(mutated, "mutated file rejected");
        assert!(removed, "removed file rejected");
        assert!(as_dir, "directory replacement rejected");
        format!("exact={} mutated_rej={} removed_rej={} dir_rej={}", exact, mutated, removed, as_dir)
    });
}

#[test]
fn r428h_07_evidence_persistence() {
    run_helper("r428h_07", || {
        let dir = tempfile::tempdir().expect("tempdir");
        let ed = dir.path().join("ev");
        let normal = persist_evidence(&ed, "normal", "normal outcome body").is_ok();
        let abnormal = persist_evidence(&ed, "abnormal", "exit_kind=TimedOut reaped=true drains_joined=true").is_ok();
        let roundtrip = fs::read_to_string(ed.join("normal.txt")).map(|s| s == "normal outcome body").unwrap_or(false);
        let raw_ok = persist_raw(&ed, "raw.bin", b"\x00\x01\x02rawbytes").is_ok();
        let raw_rt = fs::read(ed.join("raw.bin")).map(|b| b == b"\x00\x01\x02rawbytes").unwrap_or(false);
        let regfile = dir.path().join("regfile");
        fs::write(&regfile, b"x").expect("write");
        let bad = regfile.join("sub"); // parent path is a regular file -> ENOTDIR
        let bad_err = persist_evidence(&bad, "x", "y").is_err();
        assert!(normal && abnormal && roundtrip, "text persist + round-trip ok");
        assert!(raw_ok && raw_rt, "raw persist + round-trip ok");
        assert!(bad_err, "regular-file parent must cause a deterministic error reaching the caller");
        format!("text_ok={} raw_ok={} bad_parent_err={}", normal && abnormal && roundtrip, raw_ok && raw_rt, bad_err)
    });
}

// ---------- PROPOSED UNAPPROVED fault-injection controls exercising finalize_row ----------
#[test]
fn r428h_08_finalizer_spawn_error_writable() {
    run_helper("r428h_08", || {
        // INJECTED SpawnError (no process) + a WRITABLE finalizer ev: the finalizer must
        // write the started=false/spawn_error record and report started=false.
        let dir = tempfile::tempdir().expect("tempdir");
        let ev = Some(dir.path().join("ev"));
        let (row, fail) = finalize_row(&ev, "r428h_08", "injected", &[], "n/a",
            Attempt::SpawnError("injected spawn error".to_string()));
        let rec_exists = ev.as_ref().unwrap().join("r428h_08.txt").exists();
        assert!(!row.started, "spawn error => started=false");
        assert_eq!(row.stage, Stage::Attempted, "spawn error => Attempted stage");
        assert!(fail.primary.is_some(), "primary spawn failure must be preserved");
        assert!(fail.write.is_none(), "writable ev => no secondary write failure");
        assert!(rec_exists, "finalizer must have written the started=false record");
        format!("started={} stage={:?} primary={} write={} record={}", row.started, row.stage, fail.primary.is_some(), fail.write.is_some(), rec_exists)
    });
}

#[test]
fn r428h_09_finalizer_spawn_error_evidence_write_failure() {
    run_helper("r428h_09", || {
        // ACTUAL OS spawn Err (1 failed spawn attempt, zero code started) fed into the
        // REAL finalize_row with an UNWRITABLE finalizer ev (regfile/sub => ENOTDIR),
        // DISTINCT from the retained helper root used by run_helper. The finalizer must
        // PRESERVE the primary spawn failure AND SURFACE the secondary write failure —
        // the combined error is explicitly asserted, distinguishing it from a silent
        // success (Req.1). This control's OWN outcome is retained by run_helper to the
        // retained root (writable); no helper_record failure is suppressed.
        let dir = tempfile::tempdir().expect("tempdir");
        let regfile = dir.path().join("regfile");
        fs::write(&regfile, b"x").expect("write regfile");
        let ev = Some(regfile.join("sub")); // unwritable finalizer fixture, separate from retained root
        let spawn_err = Command::new("/nonexistent/qbind-node-does-not-exist")
            .spawn()
            .err()
            .map(|e| e.to_string())
            .expect("spawning a non-existent binary must return Err");
        let (row, fail) = finalize_row(&ev, "r428h_09", "injected", &[], "n/a", Attempt::SpawnError(spawn_err));
        assert!(!row.started, "spawn error => started=false");
        assert!(fail.primary.is_some(), "the primary spawn failure must be preserved");
        assert!(fail.write.is_some(), "the secondary evidence-write failure must be surfaced, not dropped");
        assert!(fail.is_err(), "combined failure is an error, distinct from silent success");
        // Req.1/Req.3 missing-capture controls for Attempt::Ran (synthetic Reaping;
        // injected interface results; NO new child/node/sleep/spawn invocation). Each
        // drives the REAL finalize_row. CASE (d) IS FIRST so the real combined-failure
        // discriminator executes before any other negative subcase can unwind the
        // helper; in the sensitivity (controls-only) derivation the later subcases are
        // NOT_REACHED, which is expected and recorded (see the control-reachability
        // matrix). A Fail.is_err() that is true from a write failure alone is vacuous;
        // the discriminator is that the missing-capture cause appears in Fail.primary.
        let mk = |bytes: &[u8]| Capture { bytes: bytes.to_vec(), dropped: 0, completion: Completion::CleanEof };
        let ran = |out: Option<Capture>, err: Option<Capture>| Reaping {
            kind: ExitKind::Natural(1),
            reaped: true,
            reap_evidence: "injected: synthetic Attempt::Ran control".to_string(),
            drains_joined: out.is_some() && err.is_some(),
            out,
            err,
            source: "injected-control",
        };
        // (d) FIRST — missing stdout + UNWRITABLE ev (regfile/sub => ENOTDIR): the exact
        //     combined-failure bug case. Both causes must be present; under the unfixed
        //     finalizer primary would be None here even though write is Some.
        {
            let d = tempfile::tempdir().expect("tempdir");
            let regfile = d.path().join("regfile");
            fs::write(&regfile, b"x").expect("write regfile");
            let ev = Some(regfile.join("sub"));
            let (_r, f) = finalize_row(&ev, "r428h_09d", "injected", &[], "n/a", Attempt::Ran(ran(None, Some(mk(b"[run-424] FATAL: x\n")))));
            assert!(f.primary.as_deref().map(|p| p.contains("missing_capture: stdout")).unwrap_or(false), "d: missing-capture primary must be recorded even when the evidence write also fails");
            assert!(f.write.is_some(), "d: unwritable ev => secondary write failure present");
            assert!(f.is_err(), "d: combined failure is an error");
        }
        // (a) missing stdout only, writable ev => primary records stdout, no write failure.
        {
            let d = tempfile::tempdir().expect("tempdir");
            let ev = Some(d.path().join("ev"));
            let (_r, f) = finalize_row(&ev, "r428h_09a", "injected", &[], "n/a", Attempt::Ran(ran(None, Some(mk(b"[run-424] FATAL: x\n")))));
            assert_eq!(f.primary.as_deref(), Some("missing_capture: stdout"), "a: missing stdout must be a primary cause");
            assert!(f.write.is_none(), "a: writable ev => no secondary write failure");
        }
        // (b) missing stderr only, writable ev.
        {
            let d = tempfile::tempdir().expect("tempdir");
            let ev = Some(d.path().join("ev"));
            let (_r, f) = finalize_row(&ev, "r428h_09b", "injected", &[], "n/a", Attempt::Ran(ran(Some(mk(b"out\n")), None)));
            assert_eq!(f.primary.as_deref(), Some("missing_capture: stderr"), "b: missing stderr must be a primary cause");
            assert!(f.write.is_none(), "b: writable ev => no secondary write failure");
        }
        // (c) both captures missing, writable ev.
        {
            let d = tempfile::tempdir().expect("tempdir");
            let ev = Some(d.path().join("ev"));
            let (_r, f) = finalize_row(&ev, "r428h_09c", "injected", &[], "n/a", Attempt::Ran(ran(None, None)));
            assert_eq!(f.primary.as_deref(), Some("missing_capture: stdout+stderr"), "c: both missing => combined primary cause");
            assert!(f.write.is_none(), "c: writable ev => no secondary write failure");
        }
        // (e) missing stdout, ev=None => primary recorded; no writes attempted.
        {
            let (_r, f) = finalize_row(&None, "r428h_09e", "injected", &[], "n/a", Attempt::Ran(ran(None, Some(mk(b"e\n")))));
            assert_eq!(f.primary.as_deref(), Some("missing_capture: stdout"), "e: missing stdout recorded with ev=None");
            assert!(f.write.is_none(), "e: ev=None => no write attempted");
        }
        // (f) positive control: complete captures, writable ev => no primary, no write.
        {
            let d = tempfile::tempdir().expect("tempdir");
            let ev = Some(d.path().join("ev"));
            let (r, f) = finalize_row(&ev, "r428h_09f", "injected", &[], "n/a", Attempt::Ran(ran(Some(mk(b"out\n")), Some(mk(b"[run-424] FATAL: y\n")))));
            assert!(!r.out_missing && !r.err_missing, "f: complete captures are not missing");
            assert!(f.primary.is_none() && f.write.is_none(), "f: complete-capture positive control has no failure");
        }
        format!("started={} primary={} write={} is_err={}", row.started, fail.primary.is_some(), fail.write.is_some(), fail.is_err())
    });
}

#[test]
fn r428h_10_finalizer_failed_wait_injected() {
    run_helper("r428h_10", || {
        // INJECTED Reaping (no process): a child NOT successfully reaped. The finalizer
        // must record reaped=false; the caller's acceptance would reject it. There is no
        // safe deterministic way to force a real std wait() error, so this is an injected
        // interface result, labeled — it still drives the common finalizer.
        let dir = tempfile::tempdir().expect("tempdir");
        let ev = Some(dir.path().join("ev"));
        let reaping = Reaping {
            kind: ExitKind::WaitErr("injected wait failure".to_string()),
            reaped: false,
            reap_evidence: "injected: wait_ok=false".to_string(),
            drains_joined: true,
            out: Some(Capture { bytes: Vec::new(), dropped: 0, completion: Completion::CleanEof }),
            err: Some(Capture { bytes: b"[run-424] FATAL: x\n".to_vec(), dropped: 0, completion: Completion::CleanEof }),
            source: "injected-control",
        };
        let (row, fail) = finalize_row(&ev, "r428h_10", "injected", &[], "n/a", Attempt::Ran(reaping));
        assert!(row.started, "a Ran attempt is started=true");
        assert!(!row.reaped, "a failed wait must record reaped=false");
        assert!(fail.write.is_none(), "writable ev => record persisted");
        format!("started={} reaped={} stage={:?}", row.started, row.reaped, row.stage)
    });
}

#[test]
fn r428h_11_reader_construction_failure_real() {
    run_helper("r428h_11", || {
        // ACTUAL OS child (1 sleep) + an INJECTED recoverable reader-construction fault on
        // reader index 1, driving the REAL Guarded::start -> collapse owned cleanup and the
        // REAL finalize_row ReaderConstructError route (NOT an injected missing-capture).
        let sleep = sleep_bin();
        let dir = tempfile::tempdir().expect("tempdir");
        let ev = Some(dir.path().join("ev"));
        let mut cmd = Command::new(&sleep);
        cmd.arg("30")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .current_dir(dir.path());
        let state = Arc::new(Mutex::new(Cleanup::default()));
        let (reaped, drains_joined, err) = match Guarded::start(cmd, state, Some(1)) {
            Started::ReaderConstructFailed { reaped, drains_joined, err } => (reaped, drains_joined, err),
            other => panic!("expected Started::ReaderConstructFailed, got {}", started_tag(&other)),
        };
        let (row, fail) = finalize_row(&ev, "r428h_11", "injected", &[], "n/a",
            Attempt::ReaderConstructError { reaped, drains_joined, err: err.clone() });
        assert!(row.started, "the child did start before reader construction failed");
        assert!(reaped, "the started child must be reaped during owned cleanup");
        assert!(matches!(row.stage, Stage::Reaped), "a reaped construction failure records stage=Reaped");
        assert!(fail.primary.is_some(), "reader-construction error recorded as primary");
        assert!(fail.write.is_none(), "writable ev => final record persisted");
        // Req.3: the lost captures under a reader-construction failure are also recorded,
        // and the original reader-construction cause is PRESERVED (append, not overwrite).
        assert!(fail.primary.as_deref().map(|p| p.contains("reader_construct_error")).unwrap_or(false), "the reader-construction primary cause must be preserved, not overwritten by the missing-capture detail");
        assert!(fail.primary.as_deref().map(|p| p.contains("missing_capture")).unwrap_or(false), "the lost captures (None) under a reader-construction failure must also be recorded as a primary cause");
        format!("reaped={} drains_joined={} stage={:?} err=[{}]", reaped, drains_joined, row.stage, err)
    });
}

// Small helper for control panic messages when a Started variant is unexpected.
fn started_tag(s: &Started) -> &'static str {
    match s {
        Started::Ok(_) => "Ok",
        Started::SpawnFailed(_) => "SpawnFailed",
        Started::ReaderConstructFailed { .. } => "ReaderConstructFailed",
    }
}
