// CMEasyRust: integration module for the C-Monitor managed deployment.
//
// Everything specific to CMEasyRust lives here so that upstream files only
// carry small, greppable `CMEasyRust:` hooks. See each submodule header for
// the invariant it implements.

use hbb_common::log;
pub mod about;
pub mod bootstrap;
pub mod client_policy;
pub mod hooks;
pub mod identity;
pub mod lifecycle;
#[cfg(windows)]
pub mod lifecycle_win;
pub mod managed_config;
pub mod policy;
pub mod product_version;
pub mod session;

pub use bootstrap::CmRole;
pub use identity::{identity_initialized, locked_app_name};

/// Second argument marking a stock `--server` child launched by a CM root
/// (`"--server" "--cm-child"`). The child opens the Instance/CMHost markers
/// so they live as long as the CM runtime tree (§7.1); nothing else changes.
pub const ARG_CM_CHILD: &str = "--cm-child";

/// Phase 1: load a sidecar identity or the permitted standalone portable default.
/// Terminates the process on failure (invariant A8); never returns an
/// identity-less process to the caller.
pub fn init_identity_or_exit() {
    if let Err(e) = identity::init_phase1() {
        // No log directory exists yet: logging is APP_NAME-derived and
        // APP_NAME is exactly what could not be established.
        eprintln!("CMEasyRust: fatal: {}", e);
        std::process::exit(2);
    }
}

#[cfg(windows)]
fn instance_key_or_exit() -> &'static str {
    match identity::instance_key() {
        Some(k) => k,
        None => {
            // Cannot happen after `init_identity_or_exit`; fail closed anyway.
            eprintln!("CMEasyRust: fatal: identity not initialised");
            std::process::exit(2);
        }
    }
}

/// Stock installation behind the root sequence: every step goes through
/// the durable hbb_common helpers (A5).
#[cfg(windows)]
struct StockInstallation;

#[cfg(windows)]
impl lifecycle::Installation for StockInstallation {
    fn apply_bootstrap(&self) -> Result<(), String> {
        bootstrap::run(&managed_config::StockConfig).map_err(|e| e.to_string())
    }
    fn renew_key_pair(&self) -> Result<Vec<u8>, String> {
        hbb_common::config::Config::renew_key_pair()
            .map(|kp| kp.1)
            .map_err(|e| e.to_string())
    }
    fn peer_id(&self) -> Result<String, String> {
        hbb_common::config::Config::get_id_durable().map_err(|e| e.to_string())
    }
    fn uuid(&self) -> Vec<u8> {
        hbb_common::get_uuid()
    }
    fn strip_env(&self) {
        bootstrap::strip_env();
    }
}

/// CM root start-up after identity (A4): ownership -> managed config ->
/// key pair -> PRE_CONNECT -> ACK -> env strip. Returns the lifetime holder
/// the caller must keep for the whole runtime; exits the process on any
/// failure with the stage's exit code (`lifecycle::Stage::exit_code`).
#[cfg(windows)]
pub fn run_cm_root_or_exit(role: CmRole) -> lifecycle_win::Ownership {
    let key = instance_key_or_exit();
    match lifecycle::run_root_sequence(
        key,
        &lifecycle_win::WinPlatform,
        &StockInstallation,
        &lifecycle::Timeouts::default(),
    ) {
        Ok(own) => own,
        Err(f) => {
            log::error!("CMEasyRust: fatal: {:?} root sequence failed: {}", role, f);
            eprintln!("CMEasyRust: fatal: {:?} root sequence failed: {}", role, f);
            std::process::exit(f.stage.exit_code());
        }
    }
}

/// Watches the Stop event on a thread and runs `on_stop` once when
/// C-Monitor signals it (explicit terminate / supersede, §7.1). The
/// ownership is moved into the thread so the markers live exactly as long
/// as this process; the thread never returns on its own.
#[cfg(windows)]
pub fn spawn_stop_watcher<F>(ownership: lifecycle_win::Ownership, on_stop: F)
where
    F: FnOnce() + Send + 'static,
{
    // A second reference is leaked so the markers survive even if the
    // watcher thread cannot be started.
    let ownership = std::sync::Arc::new(ownership);
    std::mem::forget(ownership.clone());
    // D5 v3.4: the session policy ends the request through this Stop event.
    if let Some(h) = ownership.stop_signaller() {
        let _ = SELF_STOP.set(h);
    }
    std::thread::Builder::new()
        .name("cm-stop-watcher".to_owned())
        .spawn(move || {
            ownership.wait_stop();
            log::info!("CMEasyRust: Stop signalled by C-Monitor");
            on_stop();
            // Keep the markers until the process exits.
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        })
        .map(|_| ())
        .unwrap_or_else(|e| {
            log::error!("CMEasyRust: cannot start Stop watcher: {}", e);
        });
}

#[cfg(windows)]
static SELF_STOP: std::sync::OnceLock<lifecycle_win::Handle> = std::sync::OnceLock::new();

/// D5 v3.4: ends this CM request through the CM Stop event (the root's own
/// duplicate in `--cm-server`, by name in a `--cm-child`). The root then
/// runs the explicit-Stop path (CLOSED, stock close, exit).
#[cfg(windows)]
pub fn request_self_stop() -> bool {
    let Some(key) = identity::instance_key() else {
        return false;
    };
    lifecycle_win::signal_stop(SELF_STOP.get(), key)
}

/// Stock `--server` child of a CM root: opens the markers for its lifetime
/// (handles intentionally kept until exit). No-op for any other process.
#[cfg(windows)]
pub fn hold_markers_if_cm_child() {
    if !is_cm_child_args(&std::env::args().collect::<Vec<_>>()) {
        return;
    }
    let key = instance_key_or_exit();
    let handles = lifecycle_win::open_inherited_markers(key);
    log::info!("CMEasyRust: CM child holds {} marker(s)", handles.len());
    std::mem::forget(handles);
}

/// POST (MsgNum 0, no reply, never blocks the caller) of a STATUS to
/// C-Monitor; used for CONNECTED and CLOSED. No-op outside a CM runtime
/// (no instance key).
#[cfg(windows)]
pub fn post_status(state: lifecycle::StatusState, note: Option<&str>) {
    post(lifecycle::Status::new(state, note));
}

#[cfg(windows)]
fn post(status: lifecycle::Status) {
    let Some(key) = identity::instance_key() else {
        return;
    };
    match status.to_message() {
        Ok(m) => {
            lifecycle_win::post_to_pipe(key, m.as_bytes(), &lifecycle::Timeouts::default());
        }
        Err(e) => log::warn!("CMEasyRust: STATUS {} not posted: {}", status.state, e),
    }
}

/// POST of a LOG line to C-Monitor (observability only; dropped when the
/// queue is full or no pipe listens). Prepared for a later routing of
/// selected log records; the stock log files are not touched.
#[cfg(windows)]
pub fn post_log(level: &str, msg: &str) {
    let Some(key) = identity::instance_key() else {
        return;
    };
    match lifecycle::LogLine::new(level, msg).to_message() {
        Ok(m) => {
            lifecycle_win::post_to_pipe(key, m.as_bytes(), &lifecycle::Timeouts::default());
        }
        Err(e) => log::warn!("CMEasyRust: LOG not posted: {}", e),
    }
}

/// CLOSED on the CM Stop path: POST, then a bounded wait for the sender to
/// drain the queue because the process exits right after (`post_ms`).
#[cfg(windows)]
pub fn post_closed_and_flush(note: Option<&str>) {
    post_status(lifecycle::StatusState::Closed, note);
    lifecycle_win::post_flush(lifecycle::Timeouts::default().post_ms);
}

/// D5 v3.5 (1-C): bound of the farewell - how long a Stop waits for every
/// `Connection::start` to return before the runtime goes on ending.
#[cfg(windows)]
pub const FAREWELL_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// D5 v3.5 (1-C): the farewell of a CM network runtime on an explicit Stop
/// (C-Monitor's or its own). The live sessions are closed the stock "web
/// console" way: `hbbs_http::sync::disconnect` is the signal the api-server
/// heartbeat delivers, every connection (authorized or not, any type)
/// already listens to it and answers with the stock no-retry reason "Closed
/// manually by web console" plus its own `on_close` (CM window entry,
/// optional "lock after session end"). The signal is repeated for the ids
/// still alive, so a late connection gets it too; "done" is the stock
/// `alive_conns()` being empty = every `Connection::start` returned.
/// Best effort, bounded: a connection still alive at the deadline is logged
/// and dropped with the process. The session state is ended first so the
/// closes of the farewell post no CLOSED of their own. The outcome goes to
/// C-Monitor as LOG lines (owner 2026-10-19: standard states and anything
/// unexpected are logged there).
#[cfg(windows)]
pub fn close_sessions_on_stop() {
    session::stop();
    let started = std::time::Instant::now();
    let at_stop = crate::server::Connection::alive_conns().len();
    loop {
        let ids = crate::server::Connection::alive_conns();
        if ids.is_empty() {
            break;
        }
        if started.elapsed() >= FAREWELL_MAX {
            log::warn!(
                "CMEasyRust: farewell: {} connection(s) still alive after {:?}: {:?}",
                ids.len(),
                FAREWELL_MAX,
                ids
            );
            post_log(
                "warn",
                &format!(
                    "farewell: {} connection(s) still alive after {} ms",
                    ids.len(),
                    FAREWELL_MAX.as_millis()
                ),
            );
            break;
        }
        crate::hbbs_http::sync::disconnect(ids);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let done = format!(
        "farewell done in {} ms ({} connection(s) at Stop)",
        started.elapsed().as_millis(),
        at_stop
    );
    log::info!("CMEasyRust: {}", done);
    post_log("info", &done);
    // the margin and the exit hygiene of the stock `Data::Close` path
    std::thread::sleep(std::time::Duration::from_millis(100));
    crate::server::input_service::fix_key_down_timeout_at_exit();
    let _ = crate::privacy_mode::turn_off_privacy(
        0,
        Some(crate::privacy_mode::PrivacyModeState::OffByPeer),
    );
}

/// D5 v3.5 (1-C): Stop watcher of a `--server --cm-child`. The child opens
/// the Stop event of its root by name and holds it; on Stop (C-Monitor's or
/// the child's own `request_self_stop`) it does the farewell, drains its
/// POSTs and exits with `EXIT_SESSION_END`, which the `--cm-service` root
/// takes as the end of the request (no relaunch, no stock close needed).
#[cfg(windows)]
pub fn spawn_child_stop_watcher() {
    let Some(key) = identity::instance_key() else {
        return;
    };
    let Some(stop) = lifecycle_win::open_stop_event_for_wait(key) else {
        // unexpected: this runtime ends the stock way (no farewell to the technician)
        post_log("warn", "Stop event not opened for waiting; the stock close ends this runtime");
        return;
    };
    std::thread::Builder::new()
        .name("cm-stop-watcher".to_owned())
        .spawn(move || {
            stop.wait();
            log::info!("CMEasyRust: Stop signalled (network child)");
            close_sessions_on_stop();
            lifecycle_win::post_flush(lifecycle::Timeouts::default().post_ms);
            std::process::exit(session::EXIT_SESSION_END);
        })
        .map(|_| ())
        .unwrap_or_else(|e| {
            log::error!("CMEasyRust: cannot start the child Stop watcher: {}", e);
            post_log("error", &format!("cannot start the child Stop watcher: {}", e));
        });
}

/// FROZEN: CM runtime role from argv (never from env, config or the
/// sidecar — `appid` says which deployment a process belongs to, argv says
/// whether it is currently part of a C-Monitor managed request).
///   argv[1] == "--cm-server"
///   || (argv[1] == "--server" && argv contains "--cm-child")
pub fn is_cm_runtime_args(args: &[String]) -> bool {
    args.get(1).map(String::as_str) == Some(CmRole::ARG_SERVER) || is_cm_child_args(args)
}

/// `--server --cm-child`: a stock server launched by a CM root.
pub fn is_cm_child_args(args: &[String]) -> bool {
    args.get(1).map(String::as_str) == Some("--server")
        && args.iter().skip(2).any(|a| a == ARG_CM_CHILD)
}

/// FROZEN rev 6: "CM network runtime" = `--cm-server` or `--server ...
/// --cm-child`. Gates network-runtime-only behaviour (READY/CONNECTED,
/// RD-ELEV-GATE, child marker hold). NOT "any process of a CM request":
/// `--cm-service` is a CM root but not a network runtime (false here);
/// root-only behaviour is gated by the root role in `hooks`.
pub fn is_cm_runtime() -> bool {
    static IS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS.get_or_init(|| is_cm_runtime_args(&std::env::args().collect::<Vec<_>>()))
}

/// RD-ELEV-GATE (pure form): the CM-specific restriction on top of the
/// stock elevation conditions. Outside a CM runtime nothing is restricted,
/// so manual / stock-style CMEasyRust keeps exact stock behaviour.
pub fn cm_elevation_blocked_for(is_cm_runtime: bool, is_root: bool) -> bool {
    is_cm_runtime && is_root
}

/// READY delivery state (D4v4: READY is a reliable SEND that must be
/// acknowledged by C-Monitor, never "done forever" before an ACK).
#[cfg(windows)]
pub mod ready {
    use std::sync::atomic::{AtomicU8, Ordering};
    pub const NOT_STARTED: u8 = 0;
    pub const IN_FLIGHT: u8 = 1;
    pub const ACKED: u8 = 2;
    pub static STATE: AtomicU8 = AtomicU8::new(NOT_STARTED);

    /// Claims the in-flight slot; false when another attempt is running or
    /// READY is already acknowledged.
    pub fn claim() -> bool {
        STATE
            .compare_exchange(NOT_STARTED, IN_FLIGHT, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// A failed attempt returns to NOT_STARTED so the next
    /// `RegisterPkResponse OK` may try again; success is final.
    pub fn finish(acked: bool) {
        STATE.store(if acked { ACKED } else { NOT_STARTED }, Ordering::SeqCst);
    }

    pub fn is_acked() -> bool {
        STATE.load(Ordering::SeqCst) == ACKED
    }
}

/// Bounded in-thread retry of one READY delivery: transient failures (all
/// instances busy, reply timeout, pipe I/O error) are retried this many
/// times with a pause; a NACK (definitive answer) and a missing pipe
/// (C-Monitor gone) end the attempt at once. A CM root renews its key pair
/// at start, so `RegisterPkResponse OK` arrives once per start and cannot
/// be relied on as the retry trigger.
#[cfg(windows)]
const READY_ATTEMPTS: u32 = 3;
#[cfg(windows)]
const READY_RETRY_PAUSE_MS: u64 = 5_000;

/// `RegisterPkResponse OK` (every one, not only the first): READY is sent as
/// a reliable SEND on its own thread — the stock rendezvous task never waits
/// on the pipe. One delivery in flight at a time; a NACK, timeout or missing
/// pipe leaves the state NOT_STARTED so a later registration retries, an
/// ACK is final. No hammering: at most `READY_ATTEMPTS` per registration.
#[cfg(windows)]
pub fn report_ready() {
    if !is_cm_runtime() || !ready::claim() {
        return;
    }
    let Some(key) = identity::instance_key() else {
        ready::finish(false);
        return;
    };
    let started = std::thread::Builder::new()
        .name("cm-ready".to_owned())
        .spawn(move || {
            let acked = send_ready(key);
            ready::finish(acked);
        })
        .is_ok();
    if !started {
        log::warn!("CMEasyRust: READY thread not started");
        ready::finish(false);
    }
}

/// One reliable READY delivery: SEND, wait for the correlated ACK/NACK,
/// bounded retry of transient failures. True only after an ACK.
#[cfg(windows)]
fn send_ready(key: &str) -> bool {
    let msg = match lifecycle::Status::new(lifecycle::StatusState::Ready, None).to_message() {
        Ok(m) => m,
        Err(e) => {
            log::warn!("CMEasyRust: READY not sent: {}", e);
            return false;
        }
    };
    for attempt in 1..=READY_ATTEMPTS {
        match lifecycle_win::send_to_pipe(key, msg.as_bytes(), &lifecycle::Timeouts::default()) {
            Ok(reply) => match lifecycle::parse_reply(&reply) {
                Ok(lifecycle::Reply::Ack) => {
                    log::info!("CMEasyRust: READY acknowledged by C-Monitor");
                    return true;
                }
                Ok(lifecycle::Reply::Nack { desc }) => {
                    log::warn!("CMEasyRust: READY rejected by C-Monitor: {}", desc);
                    return false;
                }
                Err(e) => {
                    log::warn!("CMEasyRust: READY reply invalid: {}", e);
                    return false;
                }
            },
            Err(lifecycle::LifecycleError::NoPipe) => {
                log::warn!("CMEasyRust: READY not delivered: no C-Monitor pipe");
                return false;
            }
            Err(e) => {
                log::warn!(
                    "CMEasyRust: READY attempt {}/{} not delivered: {}",
                    attempt,
                    READY_ATTEMPTS,
                    e
                );
            }
        }
        if attempt < READY_ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(READY_RETRY_PAUSE_MS));
        }
    }
    false
}

/// A peer connection passed stock authorization: CONNECTED is a POST that
/// names the peer (connection kind, self-reported id and name from the
/// stock `LoginRequest`) and the session policy counts the connection
/// (D5 v3.4).
#[cfg(windows)]
pub fn report_connected(conn_id: i32, kind: &str, peer_id: &str, peer_name: &str) {
    if !is_cm_runtime() {
        return;
    }
    session::on_connection_authorized(conn_id);
    post(lifecycle::Status::connected(lifecycle::Peer::new(
        kind, peer_id, peer_name,
    )));
}

/// D5 v3.4: an authorized peer connection closed (stock `on_close` reason).
/// The session policy decides CLOSED (last connection) and the session end.
#[cfg(windows)]
pub fn report_disconnected(conn_id: i32, reason: &str) {
    if !is_cm_runtime() {
        return;
    }
    session::on_connection_closed(conn_id, reason);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    // CMRT-1: frozen `is_cm_runtime` grammar.
    #[test]
    fn cm_runtime_grammar() {
        assert!(is_cm_runtime_args(&args(&["exe", "--cm-server"])));
        assert!(is_cm_runtime_args(&args(&[
            "exe",
            "--server",
            "--cm-child"
        ])));
        assert!(is_cm_runtime_args(&args(&[
            "exe",
            "--server",
            "x",
            "--cm-child"
        ])));
        assert!(!is_cm_runtime_args(&args(&["exe", "--server"])));
        assert!(!is_cm_runtime_args(&args(&["exe", "--cm-service"])));
        // Shortest valid vectors: plain manual launch and empty argv, no panic.
        assert!(!is_cm_runtime_args(&args(&["CMEasyRust.exe"])));
        assert!(!is_cm_child_args(&args(&["CMEasyRust.exe"])));
        assert!(!is_cm_runtime_args(&args(&[])));
        assert!(!is_cm_child_args(&args(&[])));
        assert!(!is_cm_runtime_args(&args(&["exe"])));
        assert!(!is_cm_runtime_args(&args(&["exe", "--cm-child"])));
        assert!(!is_cm_runtime_args(&args(&[
            "exe",
            "--cm-child",
            "--server"
        ])));
        assert!(!is_cm_child_args(&args(&[
            "exe",
            "--cm-server",
            "--cm-child"
        ])));
    }

    // ELEV-CM-1..6: CM restriction applies only in a CM runtime.
    #[test]
    fn elevation_gate_manual_vs_cm_runtime() {
        // ELEV-CM-1 manual user-level: stock unchanged.
        assert!(!cm_elevation_blocked_for(false, false));
        // ELEV-CM-2 manual SYSTEM/root: stock unchanged (no CM restriction).
        assert!(!cm_elevation_blocked_for(false, true));
        // ELEV-CM-3 --cm-server as root: blocked.
        assert!(cm_elevation_blocked_for(
            is_cm_runtime_args(&args(&["exe", "--cm-server"])),
            true
        ));
        // ELEV-CM-4 --server --cm-child as root: blocked.
        assert!(cm_elevation_blocked_for(
            is_cm_runtime_args(&args(&["exe", "--server", "--cm-child"])),
            true
        ));
        // ELEV-CM-5 CM runtime, user-level: stock-allowed elevation stays allowed.
        assert!(!cm_elevation_blocked_for(true, false));
        // ELEV-CM-6 identity initialised but manual argv: not a CM runtime.
        // (identity is never consulted by the grammar; argv alone decides.)
        assert!(!is_cm_runtime_args(&args(&["exe"])));
        assert!(!cm_elevation_blocked_for(
            is_cm_runtime_args(&args(&["exe"])),
            true
        ));
    }
}
