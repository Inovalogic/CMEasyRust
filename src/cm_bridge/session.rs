// CMEasyRust: session end policy of the CM network runtime (D5 v3.4).
//
// Owner decision 2026-10-15: a CM request is a one-shot assisted session.
// It must end by itself, without depending on C-Monitor being alive (an
// update, restart or malfunction of C-Monitor must neither stop nor prolong
// a running session):
//   - the last authorized connection was closed on purpose (operator closed
//     the session, customer closed it in the connection manager, host-side
//     policy)                                  -> end at once;
//   - the last authorized connection dropped for any other reason (network,
//     I/O error, timeout)                      -> end after `reconnect_grace`
//                                                 unless a peer reconnects;
//   - D5 v3.4.2 (owner): CONNECTED is reported once and CLOSED once, at the
//     END of the session, whatever happened in between (network drops,
//     session hops of the `--cm-service` child); a drop posts nothing, only
//     the expiry of the grace posts CLOSED("network");
//   - a `--server --cm-child` relaunched by the root after a session hop
//     continues the session: in the grace window when a technician had been
//     connected, otherwise with the remaining idle time;
//   - no authorized connection since the runtime started (nobody came)
//                                              -> end after `idle_timeout`.
// Ending means: the network runtime signals its own CM Stop event, so the
// CM root runs the very same Stop path as for an explicit C-Monitor Stop.
//
// The policy is delivered by C-Monitor in the bootstrap payload (`session`,
// C-Monitor-owned like `abi`/`request`), parsed by the root and handed to a
// `--server --cm-child` child on its command line (`--cm-session=I,G,E`).
// Missing or invalid values fall back to the compiled defaults below, never
// to "no limit".
//
// The state machine is pure (no clock, no OS) so it is unit-tested on every
// target; the Windows driver owns the timer thread and the Stop signal.

use hbb_common::log;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// Compiled defaults (owner 2026-10-16): end on purposeful close, 40 s
/// reconnect grace (the stock client retries an offline peer ~30 s after an
/// account change on the controlled side, flutter/lib/models/model.dart),
/// 180 s idle (a technician connects via CM Server within 3 minutes).
pub const DEFAULT_END_ON_CLOSE: bool = true;
pub const DEFAULT_RECONNECT_GRACE_S: u32 = 40;
pub const DEFAULT_IDLE_TIMEOUT_S: u32 = 180;

/// Upper bounds of accepted values; anything above is invalid (default).
pub const MAX_RECONNECT_GRACE_S: u32 = 3600;
pub const MAX_IDLE_TIMEOUT_S: u32 = 24 * 3600;

/// Child argument carrying the policy
/// (`--cm-session=<idle>,<grace>,<end>[,<resume>]`; D5 v3.4.2: `<idle>` is
/// the time LEFT of the request's idle limit, `<resume>` = 1 when a
/// technician had already been connected before this child was launched).
pub const ARG_CM_SESSION_PREFIX: &str = "--cm-session=";

/// D5 v3.4.2: name of the "a technician has been connected" event of a
/// `--cm-service` root (manual reset, SYSTEM-only like Stop; set by its
/// network child, read by the root when it relaunches the child).
pub fn conn_event_name(instance_key: &str) -> String {
    format!("Global\\CMEasyRust_Conn_v1_{}", instance_key)
}

/// D5 v3.4.2: the child argument the `--cm-service` root passes to a
/// (re)launched network child: remaining idle time and the resume flag.
pub fn child_arg(p: &SessionPolicy, elapsed_s: u64, resume: bool) -> String {
    let left = (p.idle_timeout_s as u64).saturating_sub(elapsed_s);
    let mut a = SessionPolicy {
        idle_timeout_s: left as u32,
        ..*p
    }
    .to_arg();
    if resume {
        a.push_str(",1");
    }
    a
}

/// D5 v3.4.1: exit code of a network runtime that ended the session but
/// could not signal the Stop event ("CMSE"). The `--cm-service` root treats
/// it as the end of the request instead of relaunching the child.
pub const EXIT_SESSION_END: i32 = 0x434D_5345;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    pub end_on_close: bool,
    pub reconnect_grace_s: u32,
    pub idle_timeout_s: u32,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        SessionPolicy {
            end_on_close: DEFAULT_END_ON_CLOSE,
            reconnect_grace_s: DEFAULT_RECONNECT_GRACE_S,
            idle_timeout_s: DEFAULT_IDLE_TIMEOUT_S,
        }
    }
}

impl SessionPolicy {
    /// From optional wire values; each invalid/missing value takes its
    /// default independently (0 is valid: "at once").
    pub fn from_parts(end: Option<bool>, grace: Option<u64>, idle: Option<u64>) -> Self {
        let d = SessionPolicy::default();
        SessionPolicy {
            end_on_close: end.unwrap_or(d.end_on_close),
            reconnect_grace_s: grace
                .filter(|v| *v <= MAX_RECONNECT_GRACE_S as u64)
                .map(|v| v as u32)
                .unwrap_or(d.reconnect_grace_s),
            idle_timeout_s: idle
                .filter(|v| *v <= MAX_IDLE_TIMEOUT_S as u64)
                .map(|v| v as u32)
                .unwrap_or(d.idle_timeout_s),
        }
    }

    /// `--cm-session=<idle>,<grace>,<end>` value part.
    pub fn to_arg(&self) -> String {
        format!(
            "{}{},{},{}",
            ARG_CM_SESSION_PREFIX,
            self.idle_timeout_s,
            self.reconnect_grace_s,
            if self.end_on_close { 1 } else { 0 }
        )
    }

    /// Parses the child argument: (policy, resume); `None` when absent or
    /// malformed (the caller then uses the defaults, no resume).
    pub fn from_args(args: &[String]) -> Option<(SessionPolicy, bool)> {
        let v = args
            .iter()
            .skip(1)
            .find_map(|a| a.strip_prefix(ARG_CM_SESSION_PREFIX))?;
        let mut it = v.split(',');
        let idle = it.next()?.parse::<u64>().ok()?;
        let grace = it.next()?.parse::<u64>().ok()?;
        let end = match it.next()? {
            "1" => true,
            "0" => false,
            _ => return None,
        };
        let resume = match it.next() {
            None => false,
            Some("1") => true,
            Some("0") => false,
            Some(_) => return None,
        };
        if it.next().is_some() {
            return None;
        }
        Some((
            SessionPolicy::from_parts(Some(end), Some(grace), Some(idle)),
            resume,
        ))
    }
}

/// Why an authorized connection was closed (from the stock close reason).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseKind {
    /// The operator (technician) closed the session.
    Operator,
    /// The customer closed it in the connection manager window.
    Customer,
    /// Host-side policy / shutdown (auto disconnect, scope violation, ...).
    Host,
    /// Anything else: network drop, I/O error, timeout - may reconnect.
    Network,
}

impl CloseKind {
    /// Stock `Connection::on_close` reasons (frozen 1.4.9 call sites).
    pub fn from_reason(reason: &str) -> CloseKind {
        match reason {
            "Peer close" | "web console" => CloseKind::Operator,
            "connection manager" => CloseKind::Customer,
            "auto disconnect" | "Session scope violation" | "switch sides" | "stop service" => {
                CloseKind::Host
            }
            _ => CloseKind::Network,
        }
    }

    pub fn is_purposeful(self) -> bool {
        !matches!(self, CloseKind::Network)
    }

    /// Note of the CLOSED status sent to C-Monitor.
    pub fn as_note(self) -> &'static str {
        match self {
            CloseKind::Operator => "operator",
            CloseKind::Customer => "customer",
            CloseKind::Host => "host",
            CloseKind::Network => "network",
        }
    }
}

/// Why the session runtime ends itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    Closed(CloseKind),
    ReconnectTimeout,
    IdleTimeout,
    /// D5 v3.4.1: the session timer is not available - fail closed.
    TimerFailed,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::Closed(CloseKind::Operator) => "closed by operator",
            EndReason::Closed(CloseKind::Customer) => "closed by customer",
            EndReason::Closed(CloseKind::Host) => "closed by host",
            EndReason::Closed(CloseKind::Network) => "connection lost",
            EndReason::ReconnectTimeout => "reconnect grace expired",
            EndReason::IdleTimeout => "idle timeout (nobody connected)",
            EndReason::TimerFailed => "session timer unavailable (fail-closed)",
        }
    }
}

/// What the caller must do after an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Post CLOSED with this note and end the session now.
    PostClosedAndEnd(CloseKind),
}

/// Pure session state.
#[derive(Debug)]
pub struct Monitor {
    policy: SessionPolicy,
    live: BTreeSet<i32>,
    deadline: Option<(Instant, EndReason)>,
    /// D5 v3.4.2: close kind reported (CLOSED note) when the armed grace
    /// expires; the drop itself posts nothing.
    pending: Option<CloseKind>,
    ended: bool,
}

impl Monitor {
    /// Runtime start: arms the idle timeout (`idle_timeout_s` = the time
    /// left of the request's idle limit). D5 v3.4.2: `resume` = a technician
    /// had been connected before this runtime started (session hop) - the
    /// runtime starts in the reconnect grace instead.
    pub fn new(policy: SessionPolicy, now: Instant, resume: bool) -> Monitor {
        let (deadline, pending) = if resume {
            (
                (
                    now + Duration::from_secs(policy.reconnect_grace_s as u64),
                    EndReason::ReconnectTimeout,
                ),
                Some(CloseKind::Network),
            )
        } else {
            (
                (
                    now + Duration::from_secs(policy.idle_timeout_s as u64),
                    EndReason::IdleTimeout,
                ),
                None,
            )
        };
        Monitor {
            policy,
            live: BTreeSet::new(),
            deadline: Some(deadline),
            pending,
            ended: false,
        }
    }

    pub fn policy(&self) -> SessionPolicy {
        self.policy
    }

    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    pub fn deadline(&self) -> Option<(Instant, EndReason)> {
        if self.ended {
            None
        } else {
            self.deadline
        }
    }

    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// D5 v3.5 (1-C): an explicit CM Stop ends the session state at once.
    /// The connections are closed by the Stop path itself; their later
    /// `on_closed` must not post a CLOSED of its own nor end the session
    /// again (the Stop path owns CLOSED).
    pub fn on_stop(&mut self) {
        self.ended = true;
        self.deadline = None;
        self.pending = None;
    }

    /// An authorized connection (idempotent per connection id): cancels the
    /// idle limit or the reconnect grace.
    pub fn on_connected(&mut self, conn_id: i32) {
        if self.ended {
            return;
        }
        self.live.insert(conn_id);
        self.deadline = None;
        self.pending = None;
    }

    /// An authorized connection closed. Unknown ids (never reported as
    /// connected) are ignored. Only a purposeful close of the last
    /// connection (with `end_on_close`) ends the session at once; anything
    /// else arms the reconnect grace and posts nothing yet.
    pub fn on_closed(&mut self, conn_id: i32, kind: CloseKind, now: Instant) -> Action {
        if self.ended || !self.live.remove(&conn_id) {
            return Action::None;
        }
        if !self.live.is_empty() {
            return Action::None;
        }
        if kind.is_purposeful() && self.policy.end_on_close {
            self.ended = true;
            self.deadline = None;
            self.pending = None;
            return Action::PostClosedAndEnd(kind);
        }
        self.deadline = Some((
            now + Duration::from_secs(self.policy.reconnect_grace_s as u64),
            EndReason::ReconnectTimeout,
        ));
        self.pending = Some(kind);
        Action::None
    }

    /// Timer check: once the armed deadline has passed, the end reason and
    /// the CLOSED note to post (only after a grace: the session had a
    /// technician; the idle end has none).
    pub fn on_tick(&mut self, now: Instant) -> Option<(EndReason, Option<CloseKind>)> {
        if self.ended {
            return None;
        }
        match self.deadline {
            Some((at, reason)) if now >= at && self.live.is_empty() => {
                self.ended = true;
                self.deadline = None;
                Some((reason, self.pending.take()))
            }
            _ => None,
        }
    }
}

// --- process-wide policy ----------------------------------------------------

static POLICY: std::sync::OnceLock<SessionPolicy> = std::sync::OnceLock::new();

/// Root: the policy from the bootstrap payload (first call wins).
pub fn set_policy(p: SessionPolicy) {
    let _ = POLICY.set(p);
}

/// Policy of this process: bootstrap (root), `--cm-session` (child) or the
/// compiled defaults.
pub fn policy() -> SessionPolicy {
    *POLICY.get_or_init(|| {
        SessionPolicy::from_args(&std::env::args().collect::<Vec<_>>())
            .map(|(p, _)| p)
            .unwrap_or_default()
    })
}

/// D5 v3.4.2: this network child continues a session after a hop
/// (`--cm-session=…,1`).
pub fn resumed() -> bool {
    SessionPolicy::from_args(&std::env::args().collect::<Vec<_>>())
        .map(|(_, r)| r)
        .unwrap_or(false)
}

// --- Windows driver ---------------------------------------------------------

#[cfg(windows)]
mod driver {
    use super::*;
    use std::sync::{Condvar, Mutex, OnceLock};

    struct Shared {
        m: Mutex<Monitor>,
        cv: Condvar,
    }

    static SHARED: OnceLock<Shared> = OnceLock::new();

    /// Starts the monitor of this network runtime (idempotent).
    pub fn start() {
        let mut fresh = false;
        let s = SHARED.get_or_init(|| {
            fresh = true;
            Shared {
                m: Mutex::new(Monitor::new(policy(), Instant::now(), resumed())),
                cv: Condvar::new(),
            }
        });
        if !fresh {
            return;
        }
        let p = policy();
        log::info!(
            "CMEasyRust: session policy: end_on_close={} reconnect_grace={}s idle_timeout={}s resume={}",
            p.end_on_close,
            p.reconnect_grace_s,
            p.idle_timeout_s,
            resumed()
        );
        let started = std::thread::Builder::new()
            .name("cm-session".to_owned())
            .spawn(move || timer_loop(s))
            .is_ok();
        if !started {
            // D5 v3.4.1 (review P2-C): without the timer the idle / grace
            // limits would silently stop applying - fail closed.
            log::error!("CMEasyRust: session timer thread not started");
            end_session(EndReason::TimerFailed);
        }
    }

    fn timer_loop(s: &'static Shared) {
        let mut g = match s.m.lock() {
            Ok(g) => g,
            Err(_) => {
                end_session(EndReason::TimerFailed); // poisoned: fail closed
                return;
            }
        };
        loop {
            if g.is_ended() {
                return;
            }
            let now = Instant::now();
            if let Some((reason, note)) = g.on_tick(now) {
                drop(g);
                // D5 v3.4.2: CLOSED once, at the end (grace expired after a
                // drop / a hop); the idle end has no technician -> no CLOSED
                if let Some(k) = note {
                    post_closed(k.as_note());
                }
                end_session(reason);
                return;
            }
            let wait = match g.deadline() {
                Some((at, _)) => at.saturating_duration_since(now),
                None => Duration::from_secs(3600),
            };
            g = match s.cv.wait_timeout(g, wait) {
                Ok((g, _)) => g,
                Err(_) => {
                    end_session(EndReason::TimerFailed); // poisoned: fail closed
                    return;
                }
            };
        }
    }

    pub fn connected(conn_id: i32) {
        let Some(s) = SHARED.get() else {
            return;
        };
        if let Ok(mut g) = s.m.lock() {
            g.on_connected(conn_id);
        }
        s.cv.notify_all();
        mark_connected();
    }

    /// D5 v3.4.2: tells a `--cm-service` root (its "connected" event) that
    /// a technician has been connected, so a child relaunched after a
    /// session hop continues in the reconnect grace. Once per process; no
    /// such event in a `--cm-server` root (no hops) - nothing to do.
    fn mark_connected() {
        static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if DONE.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Some(key) = crate::cm_bridge::identity::instance_key() {
            crate::cm_bridge::lifecycle_win::set_named_event(&conn_event_name(key));
        }
    }

    fn post_closed(note: &str) {
        crate::cm_bridge::post_status(crate::cm_bridge::lifecycle::StatusState::Closed, Some(note));
    }

    /// D5 v3.5 (1-C): explicit CM Stop - the session state ends now; the
    /// timer thread returns on its next wake-up. No-op before `start`.
    pub fn stop() {
        let Some(s) = SHARED.get() else {
            return;
        };
        if let Ok(mut g) = s.m.lock() {
            g.on_stop();
        }
        s.cv.notify_all();
    }

    /// D5 v3.5 (1-C): true once the session state ended (Stop or own end).
    pub fn stopped() -> bool {
        SHARED
            .get()
            .and_then(|s| s.m.lock().ok().map(|g| g.is_ended()))
            .unwrap_or(false)
    }

    pub fn closed(conn_id: i32, reason: &str) {
        let Some(s) = SHARED.get() else {
            return;
        };
        let kind = CloseKind::from_reason(reason);
        let action = match s.m.lock() {
            Ok(mut g) => g.on_closed(conn_id, kind, Instant::now()),
            Err(_) => Action::None,
        };
        s.cv.notify_all();
        match action {
            Action::None => {}
            Action::PostClosedAndEnd(k) => {
                post_closed(k.as_note());
                end_session(EndReason::Closed(k));
            }
        }
    }

    /// Ends the CM request: a LOG line for C-Monitor, then this runtime's
    /// own CM Stop event - the root then runs the explicit-Stop path.
    /// D5 v3.4.1 (review P2-A): the queued POSTs (CLOSED with its note, the
    /// LOG) are drained (bounded) BEFORE Stop, so the root's own CLOSED on
    /// the Stop path cannot overtake them or kill this child first.
    /// D5 v3.4.1 (review P2-C): without Stop the runtime exits with
    /// `EXIT_SESSION_END`; a `--cm-service` root ends instead of relaunching.
    fn end_session(reason: EndReason) {
        log::info!("CMEasyRust: session ended: {}", reason.as_str());
        if reason == EndReason::TimerFailed {
            // abnormal end: the reason travels in the CLOSED note (401 only
            // when a technician had been connected - C-Monitor rule)
            post_closed("error: session timer unavailable");
        }
        crate::cm_bridge::post_log("info", &format!("session ended: {}", reason.as_str()));
        crate::cm_bridge::lifecycle_win::post_flush(
            crate::cm_bridge::lifecycle::Timeouts::default().post_ms,
        );
        if !crate::cm_bridge::request_self_stop() {
            log::error!("CMEasyRust: session end could not signal Stop; exiting the runtime");
            std::process::exit(EXIT_SESSION_END);
        }
    }
}

#[cfg(windows)]
pub use driver::{
    closed as on_connection_closed, connected as on_connection_authorized, start, stop, stopped,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn p(end: bool, grace: u32, idle: u32) -> SessionPolicy {
        SessionPolicy {
            end_on_close: end,
            reconnect_grace_s: grace,
            idle_timeout_s: idle,
        }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ss11_session_end_exit_code_is_distinct() {
        // must never collide with ordinary exit codes of the stock runtime
        assert!(EXIT_SESSION_END > 255);
        assert_eq!(EXIT_SESSION_END as u32, 0x434D_5345);
        assert_ne!(
            EndReason::TimerFailed.as_str(),
            EndReason::IdleTimeout.as_str()
        );
    }

    #[test]
    fn ss1_defaults() {
        let d = SessionPolicy::default();
        assert_eq!(d, p(true, 40, 180));
    }

    #[test]
    fn ss2_arg_roundtrip_and_bad_forms() {
        let x = p(false, 30, 900);
        let a = args(&["exe", "--server", "--cm-child", &x.to_arg()]);
        assert_eq!(SessionPolicy::from_args(&a), Some((x, false)));
        assert_eq!(x.to_arg(), "--cm-session=900,30,0");
        // D5 v3.4.2: optional resume flag
        let r = args(&["exe", "--server", "--cm-child", "--cm-session=900,30,0,1"]);
        assert_eq!(SessionPolicy::from_args(&r), Some((x, true)));
        let r0 = args(&["exe", "--server", "--cm-child", "--cm-session=900,30,0,0"]);
        assert_eq!(SessionPolicy::from_args(&r0), Some((x, false)));
        for bad in [
            "--cm-session=",
            "--cm-session=1,2",
            "--cm-session=1,2,3",
            "--cm-session=a,2,1",
            "--cm-session=1,2,1,4",
            "--cm-session=1,2,1,1,1",
            "--cm-session=-1,2,1",
        ] {
            assert_eq!(
                SessionPolicy::from_args(&args(&["exe", "--server", bad])),
                None,
                "{}",
                bad
            );
        }
        assert_eq!(SessionPolicy::from_args(&args(&["exe", "--server"])), None);
    }

    #[test]
    fn ss12_child_arg_remaining_idle_and_resume() {
        let d = SessionPolicy::default();
        assert_eq!(child_arg(&d, 0, false), "--cm-session=180,40,1");
        assert_eq!(child_arg(&d, 50, false), "--cm-session=130,40,1");
        assert_eq!(child_arg(&d, 9999, false), "--cm-session=0,40,1");
        assert_eq!(child_arg(&d, 50, true), "--cm-session=130,40,1,1");
        assert_eq!(conn_event_name("ACME"), "Global\\CMEasyRust_Conn_v1_ACME");
    }

    #[test]
    fn ss13_resumed_child_starts_in_grace_and_reports_network_once() {
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 60, 600), t0, true);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(59)), None);
        assert_eq!(
            m.on_tick(t0 + Duration::from_secs(60)),
            Some((EndReason::ReconnectTimeout, Some(CloseKind::Network)))
        );
        // technician returns in time: nothing to report, session goes on
        let mut m = Monitor::new(p(true, 60, 600), t0, true);
        m.on_connected(5);
        assert_eq!(m.deadline(), None);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(5000)), None);
        assert_eq!(
            m.on_closed(5, CloseKind::Operator, t0),
            Action::PostClosedAndEnd(CloseKind::Operator)
        );
    }

    #[test]
    fn ss3_out_of_range_takes_default_per_value() {
        let x = SessionPolicy::from_parts(Some(false), Some(3601), Some(86401));
        assert_eq!(x, p(false, 40, 180));
        let y = SessionPolicy::from_parts(None, Some(0), Some(0));
        assert_eq!(y, p(true, 0, 0));
    }

    #[test]
    fn ss4_close_kinds() {
        assert_eq!(CloseKind::from_reason("Peer close"), CloseKind::Operator);
        assert_eq!(CloseKind::from_reason("web console"), CloseKind::Operator);
        assert_eq!(
            CloseKind::from_reason("connection manager"),
            CloseKind::Customer
        );
        assert_eq!(CloseKind::from_reason("auto disconnect"), CloseKind::Host);
        assert_eq!(
            CloseKind::from_reason("Session scope violation"),
            CloseKind::Host
        );
        for n in [
            "Timeout",
            "Reset by the peer",
            "End",
            "connection manager error: x",
            "os error 10054",
        ] {
            assert_eq!(CloseKind::from_reason(n), CloseKind::Network, "{}", n);
        }
        assert!(CloseKind::Customer.is_purposeful());
        assert!(!CloseKind::Network.is_purposeful());
    }

    #[test]
    fn ss5_idle_timeout_when_nobody_comes() {
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 60, 600), t0, false);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(599)), None);
        assert_eq!(
            m.on_tick(t0 + Duration::from_secs(600)),
            Some((EndReason::IdleTimeout, None)) // nobody came: no CLOSED
        );
        assert!(m.is_ended());
        assert_eq!(m.on_tick(t0 + Duration::from_secs(700)), None);
    }

    #[test]
    fn ss6_connection_disarms_idle() {
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 60, 600), t0, false);
        m.on_connected(7);
        assert_eq!(m.deadline(), None);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(10_000)), None);
    }

    #[test]
    fn ss7_purposeful_close_ends_at_once() {
        let t0 = Instant::now();
        for kind in [CloseKind::Operator, CloseKind::Customer, CloseKind::Host] {
            let mut m = Monitor::new(p(true, 60, 600), t0, false);
            m.on_connected(1);
            assert_eq!(m.on_closed(1, kind, t0), Action::PostClosedAndEnd(kind));
            assert!(m.is_ended());
            // after the end nothing changes any more
            m.on_connected(2);
            assert_eq!(m.live_count(), 0);
        }
    }

    #[test]
    fn ss8_network_drop_grace_and_reconnect() {
        // D5 v3.4.2: a drop posts nothing; CLOSED("network") only once, when
        // the grace expires without a reconnect
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 60, 600), t0, false);
        m.on_connected(1);
        assert_eq!(m.on_closed(1, CloseKind::Network, t0), Action::None);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(59)), None);
        m.on_connected(2); // reconnect within grace
        assert_eq!(m.on_tick(t0 + Duration::from_secs(120)), None);
        assert_eq!(
            m.on_closed(2, CloseKind::Network, t0 + Duration::from_secs(130)),
            Action::None
        );
        assert_eq!(
            m.on_tick(t0 + Duration::from_secs(190)),
            Some((EndReason::ReconnectTimeout, Some(CloseKind::Network)))
        );
        assert_eq!(m.on_tick(t0 + Duration::from_secs(300)), None);
    }

    #[test]
    fn ss9_last_connection_decides() {
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 60, 600), t0, false);
        m.on_connected(1);
        m.on_connected(2);
        m.on_connected(2); // idempotent
        assert_eq!(m.live_count(), 2);
        assert_eq!(m.on_closed(1, CloseKind::Operator, t0), Action::None);
        assert!(!m.is_ended());
        assert_eq!(m.on_closed(9, CloseKind::Operator, t0), Action::None); // unknown id
        assert_eq!(
            m.on_closed(2, CloseKind::Customer, t0),
            Action::PostClosedAndEnd(CloseKind::Customer)
        );
    }

    #[test]
    fn ss10_end_on_close_off_uses_grace() {
        let t0 = Instant::now();
        let mut m = Monitor::new(p(false, 0, 600), t0, false);
        m.on_connected(1);
        assert_eq!(m.on_closed(1, CloseKind::Operator, t0), Action::None);
        assert_eq!(
            m.on_tick(t0),
            Some((EndReason::ReconnectTimeout, Some(CloseKind::Operator)))
        );
    }

    #[test]
    fn ss14_explicit_stop_owns_the_end() {
        // D5 v3.5 (1-C): after Stop the closes of the farewell post nothing
        // and the timer never ends the session a second time
        let t0 = Instant::now();
        let mut m = Monitor::new(p(true, 40, 180), t0, false);
        m.on_connected(1);
        m.on_connected(2);
        m.on_stop();
        assert!(m.is_ended());
        assert_eq!(m.deadline(), None);
        assert_eq!(m.on_closed(1, CloseKind::Operator, t0), Action::None);
        assert_eq!(m.on_closed(2, CloseKind::Network, t0), Action::None);
        assert_eq!(m.on_tick(t0 + Duration::from_secs(10_000)), None);
        // a connection authorized after Stop changes nothing either
        m.on_connected(3);
        assert!(m.is_ended());
        assert_eq!(m.on_closed(3, CloseKind::Customer, t0), Action::None);
        // Stop before anybody connected: no idle end afterwards
        let mut m = Monitor::new(p(true, 40, 180), t0, false);
        m.on_stop();
        assert_eq!(m.on_tick(t0 + Duration::from_secs(181)), None);
    }
}
