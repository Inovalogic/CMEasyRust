// CMEasyRust: the only functions upstream files call.
//
// Every hook in a stock file is one call into this module, so that the
// upstream patch surface stays a handful of greppable `CMEasyRust:` lines
// and all CM logic (and its churn) lives here. Each function documents the
// stock call site it serves. Platform-specific bodies are `#[cfg(windows)]`
// with inert fallbacks so the hooks compile on every target.

use hbb_common::log;
use super::{bootstrap::CmRole, identity, ARG_CM_CHILD};

// --- identity (core_main.rs, common.rs) -------------------------------------

/// `core_main.rs`, right after `global_init()`: phase 1, exits on failure.
pub fn identity_phase1() {
    super::init_identity_or_exit();
}

/// `core_main.rs`, right after `load_custom_client()`: phase 2.
pub fn identity_phase2() {
    identity::apply_app_name();
}

/// `common.rs::read_custom_client`: `app-name` from custom.txt is ignored
/// while the sidecar-derived APP_NAME is locked.
pub fn app_name_locked() -> bool {
    identity::locked_app_name().is_some()
}

// --- roles (core_main.rs, common.rs) ----------------------------------------

/// `common.rs::IS_SERVER`: `--cm-server` is the stock server role.
pub fn is_server_role() -> bool {
    let a1 = std::env::args().nth(1);
    a1.as_deref() == Some("--server") || a1.as_deref() == Some(CmRole::ARG_SERVER)
}

/// `core_main.rs`: the argument that selects the stock `--server` branch.
pub fn is_cm_server_arg(arg: &str) -> bool {
    arg == CmRole::ARG_SERVER
}

/// `core_main.rs::init_plugins` and similar literal role checks.
pub fn is_cm_service_arg(arg: &str) -> bool {
    arg == CmRole::ARG_SERVICE
}

/// `core_main.rs`: handles `--cm-service` completely (root sequence, then
/// the stock session loop without SCM). Returns true when `arg` was that
/// role and the caller should return; false for any other argument.
pub fn run_cm_service_role(arg: &str) -> bool {
    if arg != CmRole::ARG_SERVICE {
        return false;
    }
    #[cfg(windows)]
    {
        log::info!("start --cm-service");
        let ownership = super::run_cm_root_or_exit(CmRole::Service);
        // D5 v3.4.2: session continuity across hops of the network child
        let _ = CM_SERVICE_START.set(std::time::Instant::now());
        if let Some(key) = super::identity::instance_key() {
            match super::lifecycle_win::create_conn_event(&super::session::conn_event_name(key)) {
                Ok(h) => {
                    let _ = CM_CONN.set(h);
                }
                Err(e) => log::warn!("CMEasyRust: connected event not created: {}", e),
            }
        }
        let res = hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(hbb_common::anyhow::Error::from)
            .and_then(|rt| {
                CM_SERVICE.set(ownership).ok();
                rt.block_on(crate::platform::windows::service_loop(None))
            });
        if let Err(e) = res {
            log::error!("cm service loop failed: {}", e);
        }
        // CLOSED only on an explicit CM Stop (rev 6.1 §5/§6). The stock loop
        // also returns on an IPC `Close` or a listener error; those are
        // spontaneous exits that C-Monitor sees through the process handle
        // and must not look like a processed Stop (D4v4 review P1).
        if stop_requested_raw() {
            super::post_closed_and_flush(None);
        }
        // Markers are released when the process exits (CM_SERVICE is static).
    }
    #[cfg(not(windows))]
    log::error!("--cm-service is Windows only");
    true
}

#[cfg(windows)]
static CM_SERVICE: std::sync::OnceLock<super::lifecycle_win::Ownership> =
    std::sync::OnceLock::new();

/// D5 v3.4.2: start of the `--cm-service` request (idle limit is per request,
/// not per child) and its "a technician has been connected" event.
#[cfg(windows)]
static CM_SERVICE_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
#[cfg(windows)]
static CM_CONN: std::sync::OnceLock<super::lifecycle_win::Handle> = std::sync::OnceLock::new();

/// `core_main.rs`, first statement of the stock `--server` branch:
/// `--cm-server` runs the root sequence and arms the Stop watcher; a stock
/// `--server --cm-child` holds the markers; anything else is a no-op.
pub fn before_stock_server() {
    #[cfg(windows)]
    {
        let a1 = std::env::args().nth(1);
        if a1.as_deref() == Some(CmRole::ARG_SERVER) {
            let ownership = super::run_cm_root_or_exit(CmRole::Server);
            super::session::start(); // D5 v3.4: this root is the network runtime
            super::spawn_stop_watcher(ownership, || {
                // D5 v3.5 (1-C): the technician gets the stock no-retry
                // reason before this runtime ends (bounded).
                super::close_sessions_on_stop();
                super::post_closed_and_flush(Some("stop"));
                // Stock graceful exit; bounded wait / hard kill is C-Monitor's.
                crate::platform::windows::send_close("").ok();
            });
        } else {
            super::hold_markers_if_cm_child();
            if super::is_cm_child_args(&std::env::args().collect::<Vec<_>>()) {
                super::session::start(); // D5 v3.4: policy from --cm-session
                super::spawn_child_stop_watcher(); // D5 v3.5 (1-C)
            }
        }
    }
    #[cfg(not(windows))]
    if std::env::args().nth(1).as_deref() == Some(CmRole::ARG_SERVER) {
        log::error!("--cm-server is Windows only");
        std::process::exit(2);
    }
}

// --- service loop (platform/windows.rs) -------------------------------------

/// `windows.rs::service_loop`, top of the loop: explicit Stop from C-Monitor
/// (only meaningful in the `--cm-service` root).
///
/// D5 v3.5 (1-C): the network child has its own Stop watcher (farewell to
/// the technician, then `EXIT_SESSION_END`). This hook therefore reports
/// the Stop to the stock loop only after a bounded farewell window
/// (`FAREWELL_WINDOW`), so that the loop's own exit detection of the child
/// (`cm_child_ended_session`) ends the loop first and the stock close of
/// the child after the loop is not needed. A child that does not end in
/// the window gets the stock close as before. The raw Stop state is
/// `stop_requested_raw`.
pub fn cm_stop_requested() -> bool {
    #[cfg(windows)]
    {
        if !stop_requested_raw() {
            return false;
        }
        let seen = CM_STOP_SEEN.get_or_init(std::time::Instant::now);
        seen.elapsed() >= FAREWELL_WINDOW
    }
    #[cfg(not(windows))]
    false
}

/// D5 v3.5 (1-C): the Stop event state itself (no farewell window).
#[cfg(windows)]
pub fn stop_requested_raw() -> bool {
    CM_SERVICE.get().is_some_and(|o| o.stop_requested())
}

/// D5 v3.5 (1-C): how long the `--cm-service` root lets its network child
/// end on its own after a Stop (the child's farewell is bounded by
/// `FAREWELL_MAX` = 2 s, the loop checks the child's exit every ~300 ms
/// when idle, longer while it handles IPC).
#[cfg(windows)]
pub const FAREWELL_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(windows)]
static CM_STOP_SEEN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// D5 v3.4.1 (review P2-C) `windows.rs::service_loop`: the `--server
/// --cm-child` of a `--cm-service` root exited with `EXIT_SESSION_END`
/// (session ended, Stop not signalled) -> end the loop instead of a relaunch.
/// D5 v3.5 (1-C): once Stop is signalled ANY exit of the child ends the
/// loop - after a Stop the child is never relaunched.
pub fn cm_child_ended_session(exit_code: u32) -> bool {
    #[cfg(windows)]
    let stop = stop_requested_raw();
    #[cfg(not(windows))]
    let stop = false;
    std::env::args().nth(1).as_deref() == Some(CmRole::ARG_SERVICE)
        && child_exit_ends_loop(exit_code, stop)
}

/// D5 v3.5 (1-C): pure decision for `cm_child_ended_session`.
pub fn child_exit_ends_loop(exit_code: u32, stop_requested: bool) -> bool {
    exit_code == super::session::EXIT_SESSION_END as u32 || stop_requested
}

/// `windows.rs::launch_server`: extra argument for servers launched by the
/// `--cm-service` root, empty otherwise.
pub fn server_child_extra_args() -> String {
    if std::env::args().nth(1).as_deref() == Some(CmRole::ARG_SERVICE) {
        // D5 v3.4: the session policy travels with the child (no env).
        // D5 v3.4.2: remaining idle time of the request and the resume flag
        // (a technician had been connected) for a child relaunched by a hop.
        #[cfg(windows)]
        let (elapsed, resume) = (
            CM_SERVICE_START.get().map_or(0, |t| t.elapsed().as_secs()),
            CM_CONN.get().is_some_and(|h| h.is_signalled()),
        );
        #[cfg(not(windows))]
        let (elapsed, resume) = (0, false);
        format!(
            " {} {}",
            ARG_CM_CHILD,
            super::session::child_arg(&super::session::policy(), elapsed, resume)
        )
    } else {
        String::new()
    }
}

// --- elevation gate (server/connection.rs) ----------------------------------

/// RD-ELEV-GATE: CM-specific restriction added on top of the unchanged stock
/// conditions at each portable-service entry point. True only in a CM
/// runtime (`--cm-server`, `--server --cm-child`) running as SYSTEM: such a
/// host has nothing to elevate to. Manual / stock-style runs: never true.
#[cfg(windows)]
pub fn cm_elevation_blocked() -> bool {
    super::cm_elevation_blocked_for(super::is_cm_runtime(), crate::platform::is_root())
}

// --- real executable name (RD-N7) -------------------------------------------

/// Lower-cased file name of the running executable (`CMEasyRust.exe` -> `cmeasyrust.exe`).
pub fn current_exe_file_name() -> Option<String> {
    std::env::current_exe()
        .ok()?
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
}

/// `portable_service.rs::has_running_portable_service_process`.
pub fn portable_service_process_name() -> String {
    current_exe_file_name()
        .unwrap_or_else(|| format!("{}.exe", crate::get_app_name().to_lowercase()))
}

/// `windows.rs::try_kill_rustdesk_main_window_process`: name without `.exe`.
pub fn main_window_process_stem() -> String {
    current_exe_file_name()
        .map(|n| n.trim_end_matches(".exe").to_owned())
        .unwrap_or_else(|| crate::get_app_name().to_lowercase())
}

// --- Sciter logon helper (RD-SCITER-IDENTITY) ------------------------------

/// `windows.rs::portable_service_logon_helper_paths`: per-APP_NAME dir name
/// and the real executable name for the helper copy.
pub fn sciter_helper_dir_and_exe() -> Option<(String, String)> {
    Some((
        format!("{}-sciter", crate::get_app_name().to_lowercase()),
        current_exe_file_name()?,
    ))
}

/// `portable_service.rs` Logon branch, after the helper copy succeeded:
/// copies a file-backed identity, or removes a stale helper sidecar for the
/// standalone portable default. `source_exe` is the original executable.
/// No-op before identity startup (including the existing isolated unit test).
pub fn place_helper_sidecar(
    source_exe: &str,
    helper_dir: &std::path::Path,
) -> hbb_common::ResultType<()> {
    if !identity::identity_initialized() {
        return Ok(());
    }
    sync_helper_sidecar(source_exe, helper_dir, identity::sidecar_loaded())
}

fn sync_helper_sidecar(
    source_exe: &str,
    helper_dir: &std::path::Path,
    from_sidecar: bool,
) -> hbb_common::ResultType<()> {
    use hbb_common::bail;
    let dst = identity::sidecar_path_in(helper_dir);
    match std::fs::remove_file(&dst) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if !from_sidecar {
        return Ok(());
    }
    let Some(src_dir) = std::path::Path::new(source_exe).parent() else {
        bail!("source sidecar location unknown");
    };
    let src = identity::sidecar_path_in(src_dir);
    std::fs::copy(&src, &dst)?;
    if std::fs::read(&src)? != std::fs::read(&dst)? {
        bail!("sidecar copy differs from source");
    }
    Ok(())
}

/// `portable_service.rs` cleanup closure: removes the helper's sidecar.
pub fn remove_helper_sidecar(helper_dir: &std::path::Path) {
    std::fs::remove_file(identity::sidecar_path_in(helper_dir)).ok();
}

// --- encryption (server.rs) -------------------------------------------------

/// D5 v3.5 (H): the no-retry reason sent to the technician when the
/// handshake left the connection unencrypted ("not allowed" keeps the stock
/// client from retrying; `check_if_retry`).
pub const UNENCRYPTED_REFUSED: &str = "Encrypted connection required; connection not allowed";

/// `server.rs::create_tcp_connection`, after the whole handshake block: a
/// CM network runtime refuses a connection that carries no E2E key
/// (`Stream::is_secured`), whatever left it that way - a peer without the
/// server key, a `pk mismatch` fallback, `secure = false` from the server,
/// or no own key pair. The stock pk re-registration (`set_key_confirmed`)
/// has already happened at this point and is kept. Best effort: the reason
/// is sent with a bounded timeout, then the connection is refused in any
/// case; the refusal is also a LOG line to C-Monitor. Outside a CM runtime
/// nothing changes.
pub async fn require_secured(stream: &mut hbb_common::Stream) -> hbb_common::ResultType<()> {
    use hbb_common::{bail, config::CONNECT_TIMEOUT, message_proto, timeout};
    if !refuse_unencrypted(super::is_cm_runtime(), stream.is_secured()) {
        return Ok(());
    }
    log::warn!("CMEasyRust: unencrypted connection refused (no E2E key after the handshake)");
    #[cfg(windows)]
    super::post_log("warn", "unencrypted connection refused (no E2E key after the handshake)");
    let mut misc = message_proto::Misc::new();
    misc.set_close_reason(UNENCRYPTED_REFUSED.to_owned());
    let mut msg = message_proto::Message::new();
    msg.set_misc(misc);
    match timeout(CONNECT_TIMEOUT, stream.send(&msg)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::warn!("CMEasyRust: close reason not sent: {}", e),
        Err(_) => log::warn!("CMEasyRust: close reason not sent: timeout"),
    }
    bail!("CMEasyRust: unencrypted connection refused");
}

/// D5 v3.5 (H), pure form: only a CM network runtime refuses, and only an
/// unencrypted stream; stock behaviour everywhere else.
pub fn refuse_unencrypted(is_cm_runtime: bool, secured: bool) -> bool {
    is_cm_runtime && !secured
}

/// D5 v3.5 (Rust batch 2, owner 2026-10-20): the CM window's Accept arrives
/// at the connection as ipc `Data::Authorize` and the stock receiver
/// (connection.rs:676-680) authorizes without looking at `approve-mode` or
/// the password. With `approve-mode=password` (HARD_POLICY) both CM UIs hide
/// the button, so a CM network runtime treats an incoming Authorize as a
/// side door and ignores it: the request password stays the only
/// authorization. Logged locally and to C-Monitor (LOG line). Stock
/// behaviour everywhere else (manual CMEasyRust, other approve modes).
pub fn authorize_from_cm_ignored() -> bool {
    use hbb_common::password_security::{approve_mode, ApproveMode};
    if !authorize_ignored(super::is_cm_runtime(), approve_mode() == ApproveMode::Password) {
        return false;
    }
    log::warn!("CMEasyRust: Authorize from the CM window ignored (approve-mode=password)");
    #[cfg(windows)]
    super::post_log(
        "warn",
        "Authorize from the CM window ignored (approve-mode=password)",
    );
    true
}

/// Pure form of `authorize_from_cm_ignored`: only a CM network runtime, and
/// only in password mode.
pub fn authorize_ignored(is_cm_runtime: bool, mode_is_password: bool) -> bool {
    is_cm_runtime && mode_is_password
}

// --- installation (core_main.rs) --------------------------------------------
//
// CMEasyRust is deployed and configured by C-Monitor for its CM Server (owner
// 2026-10-26, Rust batch 2.3): the stock installer, updater and the service,
// driver, printer and certificate registration are never used, in any process.

/// Stock hard option read by `config::is_disable_installation()`: hides Install
/// / Update in both UIs and turns the click-setup, `--update` and
/// `--silent-install` paths off.
const DISABLE_INSTALLATION: &str = "disable-installation";

/// The stock command line entries that install, update, uninstall or register
/// the program, its service, drivers, printer or certificate (core_main.rs).
pub const INSTALLATION_COMMANDS: &[&str] = &[
    "--install",
    "--silent-install",
    "--update",
    "--uninstall",
    "--after-install",
    "--before-uninstall",
    "--install-service",
    "--uninstall-service",
    "--install-idd",
    "--uninstall-amyuni-idd",
    "--install-remote-printer",
    "--uninstall-remote-printer",
    "--uninstall-cert",
];

/// `core_main.rs`, right after `identity_phase2()`, every process.
pub fn disable_installation() {
    hbb_common::config::HARD_SETTINGS
        .write()
        .unwrap()
        .insert(DISABLE_INSTALLATION.to_owned(), "Y".to_owned());
}

/// Detect the original process arguments before URI conversion, the Flutter
/// early return and --noinstall normalization. A URI password is still data.
pub fn installation_command(args: &[String]) -> Option<&str> {
    args.first()
        .filter(|a| INSTALLATION_COMMANDS.contains(&a.as_str()))
        .or_else(|| args.iter().find(|a| a.as_str() == "--install"))
        .map(String::as_str)
}

/// Log a refusal after the caller initialized its logger; return true when the
/// process must end. Production calls this on the same original argument list.
pub fn refuse_installation_command(args: &[String]) -> bool {
    match installation_command(args) {
        Some(a) => {
            log::warn!(
                "CMEasyRust: {} refused: installation, update and service registration are managed by C-Monitor",
                a
            );
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_args() {
        assert!(is_cm_server_arg("--cm-server"));
        assert!(!is_cm_server_arg("--server"));
        assert!(is_cm_service_arg("--cm-service"));
        assert!(!run_cm_service_role("--server"));
        assert_eq!(
            main_window_process_stem_from("cmeasyrust.exe"),
            "cmeasyrust"
        );
    }

    fn main_window_process_stem_from(n: &str) -> String {
        n.trim_end_matches(".exe").to_owned()
    }

    #[test]
    fn helper_sidecar_roundtrip_without_identity_is_noop() {
        let dir = std::env::temp_dir().join(format!("cmrd-hooks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // No identity in the test process: no-op, nothing written.
        place_helper_sidecar("C:\\nowhere\\CMEasyRust.exe", &dir).unwrap();
        assert!(!identity::sidecar_path_in(&dir).exists());
        remove_helper_sidecar(&dir);
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn hk1_child_exit_ends_loop_on_session_end_or_after_stop() {
        // D5 v3.5 (1-C): no relaunch after a Stop, whatever the exit code
        let end = super::super::session::EXIT_SESSION_END as u32;
        assert!(child_exit_ends_loop(end, false));
        assert!(!child_exit_ends_loop(0, false));
        assert!(!child_exit_ends_loop(0xFFFF_FFFF, false)); // stock exit(-1)
        assert!(child_exit_ends_loop(0, true));
        assert!(child_exit_ends_loop(0xFFFF_FFFF, true));
        assert!(child_exit_ends_loop(end, true));
    }

    #[test]
    fn hk2_only_cm_runtime_refuses_unencrypted() {
        assert!(refuse_unencrypted(true, false));
        assert!(!refuse_unencrypted(true, true));
        assert!(!refuse_unencrypted(false, false));
        assert!(!refuse_unencrypted(false, true));
        assert!(UNENCRYPTED_REFUSED.contains("not allowed")); // stock check_if_retry: no retry
    }

    #[test]
    fn hk4_installation_commands_refused_and_installation_disabled() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Rust batch 2.3: every stock install / update / service command, first or with more
        for a in INSTALLATION_COMMANDS {
            assert!(refuse_installation_command(&s(&[a])), "{}", a);
            assert!(refuse_installation_command(&s(&[a, "--debug"])), "{}", a);
        }
        // --install is honoured anywhere by the Flutter runner / main.dart
        assert!(refuse_installation_command(&s(&[
            "--connect",
            "1",
            "--install"
        ])));
        // everything else runs: UI client, run-without-install, CM roles, portable service
        for a in [
            &[][..],
            &["--noinstall"],
            &["--connect", "1"],
            &["cmeasyrust://1"],
            &["--cm-service"],
            &["--server", "--cm-child"],
            &["--server"],
            &["--service"],
            &["--portable-service"],
            &["--tray"],
            &["--password", "--update"], // a value, not the command
        ] {
            assert!(!refuse_installation_command(&s(a)), "{:?}", a);
        }
        assert_eq!(INSTALLATION_COMMANDS.len(), 13);
        // the stock hard option, process-wide, read by the stock gates
        assert!(!hbb_common::config::is_disable_installation());
        disable_installation();
        assert!(hbb_common::config::is_disable_installation());
        hbb_common::config::HARD_SETTINGS
            .write()
            .unwrap()
            .remove(DISABLE_INSTALLATION);
    }

    #[test]
    fn installation_detection_uses_original_arguments() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for a in [
            &["--install", "--noinstall"][..],
            &["--noinstall", "--install"][..],
            &["--connect", "1", "--install"][..],
        ] {
            assert_eq!(installation_command(&s(a)), Some("--install"));
        }
        for a in [
            &["rustdesk://1?password=--install"][..],
            &["cmeasyrust://1?password=%2D%2Dinstall"][..],
            &["--noinstall"][..],
            &["--password", "--update"][..],
        ] {
            assert_eq!(installation_command(&s(a)), None, "{:?}", a);
        }
    }

    #[test]
    fn portable_helper_without_sidecar_removes_stale_identity() {
        let dir = std::env::temp_dir().join(format!("cmrd-portable-helper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dst = identity::sidecar_path_in(&dir);
        std::fs::write(&dst, br#"{"version":1,"appid":"STALE"}"#).unwrap();
        // Source deliberately does not exist: a portable default must not copy it.
        sync_helper_sidecar("not-present/CMEasyRust.exe", &dir, false).unwrap();
        assert!(!dst.exists());
        sync_helper_sidecar("not-present/CMEasyRust.exe", &dir, false).unwrap();
        // Failure to remove a stale destination is an error, not a silent launch.
        std::fs::create_dir(&dst).unwrap();
        assert!(sync_helper_sidecar("not-present/CMEasyRust.exe", &dir, false).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_backed_helper_copies_exact_sidecar_and_requires_source() {
        let dir = std::env::temp_dir().join(format!("cmrd-file-helper-{}", std::process::id()));
        let src_dir = dir.join("source");
        let dst_dir = dir.join("helper");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src = identity::sidecar_path_in(&src_dir);
        let dst = identity::sidecar_path_in(&dst_dir);
        let exe = src_dir.join("CMEasyRust.exe");
        let bytes = br#"{"version":1,"appid":"SECONDARY"}"#;
        std::fs::write(&src, bytes).unwrap();
        std::fs::write(&dst, b"stale").unwrap();
        sync_helper_sidecar(exe.to_str().unwrap(), &dst_dir, true).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap().as_slice(), &bytes[..]);
        std::fs::remove_file(&src).unwrap();
        assert!(sync_helper_sidecar(exe.to_str().unwrap(), &dst_dir, true).is_err());
        assert!(!dst.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hk3_authorize_side_door_closed_only_in_cm_password_mode() {
        // Rust batch 2: CM runtime + approve-mode=password -> Authorize ignored
        assert!(authorize_ignored(true, true));
        // other approve modes keep the stock click path (not reachable under HARD_POLICY, but
        // the decision must not depend on the mode being implied)
        assert!(!authorize_ignored(true, false));
        // manual / stock-style CMEasyRust: exact stock behaviour
        assert!(!authorize_ignored(false, true));
        assert!(!authorize_ignored(false, false));
    }
}
