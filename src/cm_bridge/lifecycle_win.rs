// CMEasyRust: Win32 side of the lifecycle contract (ABI v1 §7–§8).
//
// Named kernel objects (Instance / CMHost mutexes, Stop event) with the
// frozen SDDLs — CM-managed request/recovery markers only, never a stock
// RustDesk single-instance mechanism (stock IPC owns multi-launch) — and
// the two primitives of the framed message-mode C-Monitor pipe
// (`lifecycle::encode_frame` / `decode_frame`, one frame = one pipe
// message = one WriteFile):
//   - `send_to_pipe` (SEND, MsgNum != 0): acquire an instance (ERROR_PIPE_BUSY
//     -> WaitNamedPipe only inside the connect bound), write one frame, read
//     framed replies until the one correlated by PID+TID+MsgNum arrives or
//     the reply deadline elapses; timeout -> CancelIoEx + drain. Used by
//     PRE_CONNECT and READY (both must be delivered).
//   - authorization gate (D5 v3 §2.1): two unnamed auto-reset events created
//     before PRE_CONNECT, their handle values travel in the message, and
//     after the technical ACK the caller blocks in
//     WaitForMultipleObjects([Stop, AuthFAIL, AuthOK], FALSE, auth_ms) —
//     Stop and AuthFAIL win over AuthOK, AuthOK re-checks Stop; anything
//     but AuthOK is fail closed. C-Monitor duplicates the events out of
//     this process (exact root PID) and signals exactly one of them.
//   - `post_to_pipe` (POST, MsgNum == 0): never blocks the caller — the
//     frame goes into a bounded queue served by one background sender that
//     opens the pipe once per POST (D5 v3, single pipe instance: an
//     `ERROR_PIPE_BUSY` instance is waited for with WaitNamedPipe inside the
//     POST bound and tried once more; no resend, drop on any failure),
//     writes one frame, closes. Used by CONNECTED, CLOSED and LOG.
// `GetOverlappedResult` is consulted only after ERROR_IO_PENDING; an
// immediate completion uses the immediate byte count, and a synchronous
// ERROR_MORE_DATA means "the whole local buffer is one chunk". The
// DataLen/CRC of the frame validate the reassembly. Nothing in here decides
// policy; `lifecycle.rs` does.
//
// Build note: compiled for x86_64-pc-windows-gnu with the `windows` 0.61
// crate and exercised under Wine against the C-Monitor pipe server
// (D4v3 report); not yet run on real Windows.

use hbb_common::log;
use super::lifecycle::{
    self, IoStart, LifecycleError, Platform, Timeouts, SDDL_CM_ONLY, SDDL_INSTANCE,
};
use std::{
    os::windows::ffi::OsStrExt,
    time::{Duration, Instant},
};
use windows::{
    core::{HRESULT, PCWSTR},
    Win32::{
        Foundation::{
            CloseHandle, DuplicateHandle, GetLastError, DUPLICATE_HANDLE_OPTIONS, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
            ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, HLOCAL, WAIT_OBJECT_0, WAIT_TIMEOUT,
            WIN32_ERROR,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
        },
        System::{
            Pipes::{SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE},
            Threading::{
                CreateEventW, CreateMutexW, GetCurrentProcess, GetCurrentProcessId,
                GetCurrentThreadId, OpenEventW, OpenMutexW, ResetEvent, SetEvent,
                WaitForMultipleObjects, WaitForSingleObject, INFINITE, SYNCHRONIZATION_SYNCHRONIZE,
                EVENT_MODIFY_STATE,
            },
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        },
    },
};

// --- handles ----------------------------------------------------------------

/// Closes the handle on drop. Kept private to this module; the stock
/// `terminal_helper::OwnedHandle` is `pub` but lives in a feature-gated
/// module and we do not want a cross dependency for a 10-line type.
pub struct Handle(HANDLE);

// SAFETY: kernel handles are process-global integers; the objects behind
// them are thread safe for the operations used here.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // Best effort; a failed close of a handle we own has no remedy.
            unsafe { CloseHandle(self.0).ok() };
        }
    }
}

/// Lifetime holder of a CM root: dropping it releases Instance, CMHost and
/// the Stop event (children that opened them keep them alive, §7.1).
pub struct Ownership {
    _instance: Handle,
    _cmhost: Handle,
    stop: Handle,
}

impl Ownership {
    /// Non-blocking: has C-Monitor signalled Stop?
    pub fn stop_requested(&self) -> bool {
        unsafe { WaitForSingleObject(self.stop.raw(), 0) == WAIT_OBJECT_0 }
    }

    /// D5 v3.4: a separate EVENT_MODIFY_STATE handle of this root's Stop
    /// event, so the session policy can end the request through the very
    /// same Stop path after the ownership was moved into the watcher.
    pub fn stop_signaller(&self) -> Option<Handle> {
        let mut dup = HANDLE::default();
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.stop.raw(),
                GetCurrentProcess(),
                &mut dup,
                EVENT_MODIFY_STATE.0,
                false,
                DUPLICATE_HANDLE_OPTIONS(0),
            )
        }
        .ok()?;
        Some(Handle(dup))
    }

    /// Blocks the calling thread until Stop is signalled (watcher threads).
    pub fn wait_stop(&self) {
        loop {
            if unsafe { WaitForSingleObject(self.stop.raw(), INFINITE) } == WAIT_OBJECT_0 {
                return;
            }
            // WAIT_FAILED on a handle we own should not happen; do not spin.
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn is_win32(e: &windows::core::Error, w: WIN32_ERROR) -> bool {
    e.code() == HRESULT::from_win32(w.0)
}

/// Win32 error code carried by a `windows` error (HRESULT_FROM_WIN32).
fn win32_code(e: &windows::core::Error) -> u32 {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

/// Immediate result of an overlapped call, classified by the pure rule.
fn io_start(r: &windows::core::Result<()>, immediate: u32) -> IoStart {
    match r {
        Ok(()) => lifecycle::classify_io_start(true, 0, immediate),
        Err(e) => lifecycle::classify_io_start(false, win32_code(e), immediate),
    }
}

/// Security attributes from an SDDL string; the descriptor is freed on drop.
struct Sddl {
    psd: PSECURITY_DESCRIPTOR,
    sa: SECURITY_ATTRIBUTES,
}

impl Sddl {
    fn new(sddl: &str) -> Result<Sddl, LifecycleError> {
        let w = wide(sddl);
        let mut psd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR::from_raw(w.as_ptr()),
                SDDL_REVISION_1,
                &mut psd,
                None,
            )
        }
        .map_err(|e| LifecycleError::Object(format!("SDDL conversion failed: {}", e)))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd.0,
            bInheritHandle: false.into(),
        };
        Ok(Sddl { psd, sa })
    }

    fn attrs(&self) -> *const SECURITY_ATTRIBUTES {
        &self.sa
    }
}

impl Drop for Sddl {
    fn drop(&mut self) {
        if !self.psd.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.psd.0))) };
        }
    }
}

/// Creates a named mutex; `Busy` when it already existed (held by another
/// top-level runtime). We never take mutex ownership (`bInitialOwner =
/// false`): the object's existence is the marker, not its lock state, so a
/// crashed holder does not leave an abandoned-mutex state to interpret.
fn create_marker(name: &str, sddl: &str) -> Result<Handle, LifecycleError> {
    let sddl = Sddl::new(sddl)?;
    let w = wide(name);
    let h = match unsafe { CreateMutexW(Some(sddl.attrs()), false, PCWSTR::from_raw(w.as_ptr())) } {
        Ok(h) => h,
        // Exists, but its DACL does not admit us: still another runtime.
        Err(e) if is_win32(&e, ERROR_ACCESS_DENIED) => {
            return Err(LifecycleError::Busy(format!(
                "{} exists (access denied)",
                name
            )))
        }
        Err(e) => {
            return Err(LifecycleError::Object(format!(
                "CreateMutex {} failed: {}",
                name, e
            )))
        }
    };
    // GetLastError is only meaningful right after a successful create.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let h = Handle(h);
    if existed {
        return Err(LifecycleError::Busy(format!("{} already exists", name)));
    }
    Ok(h)
}

fn create_stop_event(name: &str) -> Result<Handle, LifecycleError> {
    let sddl = Sddl::new(SDDL_CM_ONLY)?;
    let w = wide(name);
    let h = unsafe {
        CreateEventW(
            Some(sddl.attrs()),
            true,  // manual reset: stays signalled for every waiter
            false, // not signalled
            PCWSTR::from_raw(w.as_ptr()),
        )
    }
    .map_err(|e| LifecycleError::Object(format!("CreateEvent {} failed: {}", name, e)))?;
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let h = Handle(h);
    if existed {
        // Only SYSTEM can hold it (SDDL). A C-Monitor handle left over from
        // a previous supersede sequence must not stop the new root at once.
        log::warn!("CMEasyRust: Stop event {} pre-existed; resetting it", name);
        unsafe { ResetEvent(h.raw()) }
            .map_err(|e| LifecycleError::Object(format!("ResetEvent failed: {}", e)))?;
    }
    Ok(h)
}

// --- Platform impl ----------------------------------------------------------

pub struct WinPlatform;

impl Platform for WinPlatform {
    type Ownership = Ownership;

    fn claim_cm_root(&self, instance_key: &str) -> Result<Ownership, LifecycleError> {
        let instance = create_marker(&lifecycle::instance_mutex_name(instance_key), SDDL_INSTANCE)?;
        // Instance was fresh, so CMHost cannot legitimately exist; if it does
        // the machine state is inconsistent and we fail closed as Busy.
        let cmhost = create_marker(&lifecycle::cmhost_mutex_name(instance_key), SDDL_CM_ONLY)?;
        let stop = create_stop_event(&lifecycle::stop_event_name(instance_key))?;
        Ok(Ownership {
            _instance: instance,
            _cmhost: cmhost,
            stop,
        })
    }

    fn preconnect(
        &self,
        instance_key: &str,
        message: &str,
        t: &Timeouts,
    ) -> Result<Vec<u8>, LifecycleError> {
        send_to_pipe(instance_key, message.as_bytes(), t)
    }

    type AuthGate = AuthGate;

    fn create_auth_gate(&self) -> Result<AuthGate, LifecycleError> {
        AuthGate::create()
    }

    fn auth_gate_wire(&self, gate: &AuthGate) -> (String, String) {
        (gate.ok.wire(), gate.fail.wire())
    }

    fn wait_authorization(
        &self,
        ownership: &Ownership,
        gate: AuthGate,
        t: &Timeouts,
    ) -> Result<(), LifecycleError> {
        // The gate is moved in and dropped (closed) at the end of this call
        // on every path.
        let handles = [ownership.stop.raw(), gate.fail.raw(), gate.ok.raw()];
        let r = unsafe { WaitForMultipleObjects(&handles, false, t.auth_ms) };
        let outcome = if r == WAIT_OBJECT_0 {
            Err(LifecycleError::Denied("stop".to_owned()))
        } else if r.0 == WAIT_OBJECT_0.0 + 1 {
            Err(LifecycleError::Denied("authorization denied".to_owned()))
        } else if r.0 == WAIT_OBJECT_0.0 + 2 {
            // AuthOK: one more immediate Stop check (Stop wins when both are
            // signalled, however the wait ordered them).
            if ownership.stop_requested() {
                Err(LifecycleError::Denied("stop".to_owned()))
            } else {
                Ok(())
            }
        } else if r == WAIT_TIMEOUT {
            Err(LifecycleError::Timeout("authorization".to_owned()))
        } else {
            Err(LifecycleError::Object(format!(
                "WaitForMultipleObjects on the authorization gate failed: {}",
                unsafe { GetLastError() }.0
            )))
        };
        drop(gate);
        outcome
    }
}

/// The two unnamed events of one PRE_CONNECT attempt (D5 v3 §2.1). Auto
/// reset, not signalled, default DACL, not inheritable: C-Monitor takes
/// them over with DuplicateHandle(PROCESS_DUP_HANDLE on this process), so no
/// name and no SDDL exist for them. Dropped = both handles closed.
pub struct AuthGate {
    ok: Handle,
    fail: Handle,
}

impl AuthGate {
    pub fn create() -> Result<AuthGate, LifecycleError> {
        let mk = |what: &str| -> Result<Handle, LifecycleError> {
            let h = unsafe { CreateEventW(None, false, false, PCWSTR::null()) }
                .map_err(|e| LifecycleError::Object(format!("CreateEvent {} failed: {}", what, e)))?;
            Ok(Handle(h))
        };
        let ok = mk("AuthOK")?;
        let fail = mk("AuthFAIL")?;
        Ok(AuthGate { ok, fail })
    }

    /// Wire forms `(auth_ok_handle, auth_fail_handle)`.
    pub fn wire(&self) -> (String, String) {
        (self.ok.wire(), self.fail.wire())
    }

    /// Test/diagnostic access to the raw values (never logged in production).
    pub fn raw_values(&self) -> (u64, u64) {
        (self.ok.raw().0 as usize as u64, self.fail.raw().0 as usize as u64)
    }
}

impl Handle {
    /// `lifecycle::handle_wire` of this handle's value.
    fn wire(&self) -> String {
        lifecycle::handle_wire(self.0 .0 as usize as u64)
    }
}

// --- markers opened by children (§7.1) --------------------------------------

/// Opens Instance and CMHost without creating them. For stock `--server`
/// children of a CM root: the markers then outlive the root for as long as
/// an orphaned child runs. Returns what could be opened; absence is not an
/// error (a child of a non-CM runtime finds nothing).
pub fn open_inherited_markers(instance_key: &str) -> Vec<Handle> {
    let mut out = Vec::new();
    for name in [
        lifecycle::cmhost_mutex_name(instance_key),
        lifecycle::instance_mutex_name(instance_key),
    ] {
        let w = wide(&name);
        match unsafe {
            OpenMutexW(
                SYNCHRONIZATION_SYNCHRONIZE,
                false,
                PCWSTR::from_raw(w.as_ptr()),
            )
        } {
            Ok(h) => out.push(Handle(h)),
            Err(e) => log::info!("CMEasyRust: marker {} not opened: {}", name, e),
        }
    }
    out
}

/// D5 v3.4: signals this installation's CM Stop event - through the root's
/// own duplicate when given, otherwise opened by name (a `--cm-child` runs
/// as SYSTEM like its root; the event DACL is SYSTEM-only). True when set.
pub fn signal_stop(own: Option<&Handle>, instance_key: &str) -> bool {
    if let Some(h) = own {
        return unsafe { SetEvent(h.raw()) }.is_ok();
    }
    let w = wide(&lifecycle::stop_event_name(instance_key));
    match unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR::from_raw(w.as_ptr())) } {
        Ok(h) => {
            let h = Handle(h);
            unsafe { SetEvent(h.raw()) }.is_ok()
        }
        Err(e) => {
            log::warn!("CMEasyRust: Stop event not opened: {}", e);
            false
        }
    }
}

/// D5 v3.4.2: the "a technician has been connected" event of a
/// `--cm-service` root (same SYSTEM-only DACL and pre-existing handling as
/// Stop: a leftover is reset, the new request starts unconnected).
pub fn create_conn_event(name: &str) -> Result<Handle, LifecycleError> {
    create_stop_event(name)
}

/// D5 v3.4.2: sets a named event of this installation (opened by name with
/// EVENT_MODIFY_STATE only). False when it does not exist / cannot be set.
pub fn set_named_event(name: &str) -> bool {
    let w = wide(name);
    match unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR::from_raw(w.as_ptr())) } {
        Ok(h) => {
            let h = Handle(h);
            unsafe { SetEvent(h.raw()) }.is_ok()
        }
        Err(_) => false,
    }
}

impl Handle {
    /// D5 v3.4.2: non-blocking state of an event handle.
    pub fn is_signalled(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }

    /// D5 v3.5 (1-C): blocks the calling thread until the event is
    /// signalled (same loop as `Ownership::wait_stop`).
    pub fn wait(&self) {
        loop {
            if unsafe { WaitForSingleObject(self.0, INFINITE) } == WAIT_OBJECT_0 {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// D5 v3.5 (1-C): the Stop event of this installation opened by name with
/// SYNCHRONIZE only (a `--server --cm-child` runs as SYSTEM like its root,
/// so the Stop DACL admits it). The handle is kept for the child's lifetime:
/// the event then survives a crash of the root and C-Monitor's Stop still
/// reaches the orphaned child. None when the event does not exist.
pub fn open_stop_event_for_wait(instance_key: &str) -> Option<Handle> {
    let w = wide(&lifecycle::stop_event_name(instance_key));
    match unsafe {
        OpenEventW(
            SYNCHRONIZATION_SYNCHRONIZE,
            false,
            PCWSTR::from_raw(w.as_ptr()),
        )
    } {
        Ok(h) => Some(Handle(h)),
        Err(e) => {
            log::warn!("CMEasyRust: Stop event not opened for waiting: {}", e);
            None
        }
    }
}

// --- SEND: reliable request/reply (PRE_CONNECT, READY) ----------------------

/// One SEND transaction: frame `data` with this process/thread and the next
/// per-thread MsgNum, acquire a pipe instance, write the frame, then read
/// framed replies until the one with the same PID/TID/MsgNum arrives.
/// Unrelated or stale replies are discarded. Returns the reply Data.
pub fn send_to_pipe(instance_key: &str, data: &[u8], t: &Timeouts) -> Result<Vec<u8>, LifecycleError> {
    let pid = unsafe { GetCurrentProcessId() };
    let tid = unsafe { GetCurrentThreadId() };
    let msg_num = lifecycle::thread_msg_num();
    let frame = lifecycle::encode_frame(pid, tid, msg_num, data)?;
    let name = lifecycle::preconnect_pipe_name(instance_key);
    let pipe = PipeClient::connect(&name, t.connect_ms)?;
    let deadline = Instant::now() + Duration::from_millis(t.reply_ms as u64);
    pipe.write_frame(&frame, remaining_ms(deadline))?;
    let mut discarded = 0u32;
    loop {
        let reply = pipe.read_frame(deadline)?;
        if reply.pid == pid && reply.tid == tid && reply.msg_num == msg_num {
            if discarded > 0 {
                log::info!("CMEasyRust: SEND discarded {} unrelated reply frame(s)", discarded);
            }
            return Ok(reply.data);
        }
        discarded += 1;
        log::debug!(
            "CMEasyRust: SEND reply for ({:08X},{:08X},{:08X}) is not mine ({:08X},{:08X},{:08X}), discarded",
            reply.pid,
            reply.tid,
            reply.msg_num,
            pid,
            tid,
            msg_num
        );
    }
    // `pipe` is closed on return: the server waits for that close before it
    // disconnects its end (reply delivery before DisconnectNamedPipe).
}

// --- POST: fire-and-forget through one bounded background sender -----------

/// Capacity of the POST queue; a full queue drops the POST (never blocks).
pub const POST_QUEUE_LEN: usize = 32;

struct PostJob {
    pipe_name: String,
    frame: Vec<u8>,
    bound_ms: u32,
}

/// Outcome of one POST attempt (logged by the sender, never acted upon).
#[derive(Debug, PartialEq, Eq)]
pub enum PostOutcome {
    Sent,
    /// No C-Monitor pipe: dropped at once.
    NoPipe,
    /// All instances busy: dropped at once, no `WaitNamedPipe`.
    Busy,
    /// Pending write did not finish within the bound: cancelled, dropped.
    Timeout,
    Dropped(String),
}

/// `None` once the sender thread could not be started: every POST is then
/// dropped at once (counted in `dropped_full`).
static POST_QUEUE: std::sync::OnceLock<Option<std::sync::mpsc::SyncSender<PostJob>>> =
    std::sync::OnceLock::new();
static POST_STATS: PostStats = PostStats {
    queued: std::sync::atomic::AtomicU32::new(0),
    dropped_full: std::sync::atomic::AtomicU32::new(0),
    sent: std::sync::atomic::AtomicU32::new(0),
    failed: std::sync::atomic::AtomicU32::new(0),
};

/// Counters for diagnostics and tests (never consulted by the runtime).
pub struct PostStats {
    pub queued: std::sync::atomic::AtomicU32,
    pub dropped_full: std::sync::atomic::AtomicU32,
    pub sent: std::sync::atomic::AtomicU32,
    pub failed: std::sync::atomic::AtomicU32,
}

pub fn post_stats() -> &'static PostStats {
    &POST_STATS
}

/// The one background sender of the process, started lazily on the first
/// POST (one thread for all POSTs, never one per message).
fn post_sender() -> Option<&'static std::sync::mpsc::SyncSender<PostJob>> {
    POST_QUEUE
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<PostJob>(POST_QUEUE_LEN);
            let started = std::thread::Builder::new()
                .name("cm-pipe-post".to_owned())
                .spawn(move || {
                    use std::sync::atomic::Ordering::SeqCst;
                    while let Ok(job) = rx.recv() {
                        match post_once(&job) {
                            PostOutcome::Sent => {
                                POST_STATS.sent.fetch_add(1, SeqCst);
                                log::debug!("CMEasyRust: POST sent");
                            }
                            other => {
                                POST_STATS.failed.fetch_add(1, SeqCst);
                                log::info!("CMEasyRust: POST dropped: {:?}", other);
                            }
                        }
                    }
                })
                .is_ok();
            if started {
                Some(tx)
            } else {
                log::error!("CMEasyRust: POST sender thread not started; POSTs are dropped");
                None
            }
        })
        .as_ref()
}

/// POST `data` (MsgNum 0): queued for the background sender and returned
/// at once. `false` = dropped (queue full or sender unavailable); the caller
/// never waits and never cares.
pub fn post_to_pipe(instance_key: &str, data: &[u8], t: &Timeouts) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let pid = unsafe { GetCurrentProcessId() };
    let tid = unsafe { GetCurrentThreadId() };
    let frame = match lifecycle::encode_frame(pid, tid, lifecycle::MSGNUM_POST, data) {
        Ok(f) => f,
        Err(e) => {
            log::warn!("CMEasyRust: POST not queued: {}", e);
            return false;
        }
    };
    let job = PostJob {
        pipe_name: lifecycle::preconnect_pipe_name(instance_key),
        frame,
        bound_ms: t.post_ms,
    };
    match post_sender().map(|tx| tx.try_send(job)) {
        Some(Ok(())) => {
            POST_STATS.queued.fetch_add(1, SeqCst);
            true
        }
        _ => {
            POST_STATS.dropped_full.fetch_add(1, SeqCst);
            log::info!("CMEasyRust: POST dropped (queue full)");
            false
        }
    }
}

/// Bounded wait until every queued POST has been handled by the sender
/// (sent or dropped). Used only right before a CM root exits, so a CLOSED
/// POST gets its chance; the bound keeps Stop handling finite.
pub fn post_flush(bound_ms: u32) {
    use std::sync::atomic::Ordering::SeqCst;
    let deadline = Instant::now() + Duration::from_millis(bound_ms as u64);
    loop {
        let handled = POST_STATS.sent.load(SeqCst) + POST_STATS.failed.load(SeqCst);
        if handled >= POST_STATS.queued.load(SeqCst) || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One POST delivery: `CreateFile`; with the single pipe instance (D5 v3) an
/// `ERROR_PIPE_BUSY` is waited out with `WaitNamedPipe` inside the POST
/// bound and `CreateFile` is tried once more (instance acquisition on the
/// sender thread, never a resend; the caller returned long ago). Anything
/// else = drop. Then one `WriteFile` of the whole frame (pending -> bounded
/// wait -> CancelIoEx + drain), close. No reply is ever read.
fn post_once(job: &PostJob) -> PostOutcome {
    let w = wide(&job.pipe_name);
    let open = || unsafe {
        CreateFileW(
            PCWSTR::from_raw(w.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    };
    let pipe = match open() {
        Ok(h) => Handle(h),
        Err(e) if is_win32(&e, ERROR_FILE_NOT_FOUND) => return PostOutcome::NoPipe,
        Err(e) if is_win32(&e, ERROR_PIPE_BUSY) => {
            if !unsafe { WaitNamedPipeW(PCWSTR::from_raw(w.as_ptr()), job.bound_ms) }.as_bool() {
                return PostOutcome::Busy;
            }
            match open() {
                Ok(h) => Handle(h),
                Err(e) if is_win32(&e, ERROR_FILE_NOT_FOUND) => return PostOutcome::NoPipe,
                Err(e) if is_win32(&e, ERROR_PIPE_BUSY) => return PostOutcome::Busy,
                Err(e) => return PostOutcome::Dropped(format!("open failed: {}", e)),
            }
        }
        Err(e) => return PostOutcome::Dropped(format!("open failed: {}", e)),
    };
    let event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
        Ok(h) => Handle(h),
        Err(e) => return PostOutcome::Dropped(format!("event creation failed: {}", e)),
    };
    let client = PipeClient { pipe, event };
    match client.write_frame(&job.frame, job.bound_ms) {
        Ok(()) => PostOutcome::Sent,
        Err(LifecycleError::Timeout(_)) => PostOutcome::Timeout,
        Err(e) => PostOutcome::Dropped(e.to_string()),
    }
}

// --- pipe client ------------------------------------------------------------

/// Client end of one pipe instance. `pub(crate)` only for the Windows test
/// client that writes deliberately malformed frames; the runtime goes
/// through `send_to_pipe` / `post_to_pipe`.
pub(crate) struct PipeClient {
    pipe: Handle,
    event: Handle,
}

/// Local read chunk; a frame longer than this arrives through
/// `ERROR_MORE_DATA` continuation.
const READ_CHUNK: usize = 8192;

impl PipeClient {
    /// Opens the client end with overlapped I/O. `ERROR_PIPE_BUSY` (all
    /// instances serving other clients) waits with `WaitNamedPipe` only
    /// inside the connect bound (instance acquisition, not a protocol
    /// retry); a missing pipe is terminal at once because the server exists
    /// before the root (A7).
    pub(crate) fn connect(name: &str, timeout_ms: u32) -> Result<PipeClient, LifecycleError> {
        let w = wide(name);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let pipe = loop {
            let r = unsafe {
                CreateFileW(
                    PCWSTR::from_raw(w.as_ptr()),
                    FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            };
            match r {
                Ok(h) => break Handle(h),
                Err(e) if is_win32(&e, ERROR_PIPE_BUSY) => {
                    let left = remaining_ms(deadline);
                    if left == 0 {
                        return Err(LifecycleError::Timeout("pipe stayed busy".to_owned()));
                    }
                    log::debug!("CMEasyRust: all pipe instances busy, waiting up to {} ms", left);
                    if !unsafe { WaitNamedPipeW(PCWSTR::from_raw(w.as_ptr()), left) }.as_bool() {
                        return Err(LifecycleError::Timeout("pipe stayed busy".to_owned()));
                    }
                }
                Err(e) if is_win32(&e, ERROR_FILE_NOT_FOUND) => return Err(LifecycleError::NoPipe),
                Err(e) => return Err(LifecycleError::Pipe(format!("open failed: {}", e))),
            }
        };
        // Message read mode must be explicit on the client handle: the
        // server creates a PIPE_TYPE_MESSAGE pipe, but a client opened with
        // CreateFile reads in byte mode until told otherwise.
        unsafe { SetNamedPipeHandleState(pipe.raw(), Some(&PIPE_READMODE_MESSAGE), None, None) }
            .map_err(|e| LifecycleError::Pipe(format!("message read mode failed: {}", e)))?;
        let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| LifecycleError::Pipe(format!("event creation failed: {}", e)))?;
        Ok(PipeClient {
            pipe,
            event: Handle(event),
        })
    }

    /// One frame = exactly one `WriteFile` (never fragmented at the
    /// application level; the message-mode pipe delivers it as one message).
    pub(crate) fn write_frame(&self, frame: &[u8], timeout_ms: u32) -> Result<(), LifecycleError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let mut ov = OVERLAPPED {
            hEvent: self.event.raw(),
            ..Default::default()
        };
        // Windows 7: a non-NULL byte-count pointer even for OVERLAPPED I/O;
        // on immediate success it holds the final count.
        let mut immediate = 0u32;
        unsafe { ResetEvent(self.event.raw()).ok() };
        let r = unsafe { WriteFile(self.pipe.raw(), Some(frame), Some(&mut immediate), Some(&mut ov)) };
        let done = match io_start(&r, immediate) {
            IoStart::Pending => {
                log::debug!("CMEasyRust: pipe write pending");
                self.wait_pending(&ov, deadline, "pipe write")?
            }
            other => {
                log::debug!("CMEasyRust: pipe write completed synchronously");
                other
            }
        };
        match done {
            IoStart::Complete(n) if n as usize == frame.len() => Ok(()),
            IoStart::Complete(n) => Err(LifecycleError::Pipe(format!(
                "short write ({} of {} bytes)",
                n,
                frame.len()
            ))),
            IoStart::Closed => Err(LifecycleError::Pipe("pipe closed".to_owned())),
            IoStart::MoreData(_) => Err(LifecycleError::Pipe("unexpected ERROR_MORE_DATA".to_owned())),
            IoStart::Failed(code) => Err(LifecycleError::Pipe(format!("write failed: Win32 error {}", code))),
            IoStart::Pending => Err(LifecycleError::Pipe("write still pending".to_owned())),
        }
    }

    /// Reads exactly one pipe message and validates it as a frame. The same
    /// generic reader for every reply (no "ACK is small" shortcut):
    /// `ReadFile` into an 8 KiB chunk; a synchronous `ERROR_MORE_DATA` means
    /// the whole chunk belongs to this message (no `GetOverlappedResult`),
    /// `ERROR_IO_PENDING` -> wait -> `GetOverlappedResult` (its count, and
    /// `ERROR_MORE_DATA` there continues too); success appends the exact
    /// count. Bounded by the frame bound and `deadline`; the DataLen/CRC of
    /// the frame validate the reassembly.
    pub(crate) fn read_frame(&self, deadline: Instant) -> Result<lifecycle::Frame, LifecycleError> {
        let mut acc: Vec<u8> = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            let mut ov = OVERLAPPED {
                hEvent: self.event.raw(),
                ..Default::default()
            };
            let mut immediate = 0u32;
            unsafe { ResetEvent(self.event.raw()).ok() };
            let r = unsafe { ReadFile(self.pipe.raw(), Some(&mut chunk[..]), Some(&mut immediate), Some(&mut ov)) };
            let done = match io_start(&r, immediate) {
                IoStart::Pending => {
                    log::debug!("CMEasyRust: pipe read pending");
                    self.wait_pending(&ov, deadline, "pipe read")?
                }
                // Synchronous partial message: the whole chunk belongs to
                // this message; GetOverlappedResult is NOT consulted.
                IoStart::MoreData(_) => {
                    log::debug!("CMEasyRust: pipe read completed synchronously (more data)");
                    IoStart::MoreData(READ_CHUNK as u32)
                }
                other => {
                    log::debug!("CMEasyRust: pipe read completed synchronously");
                    other
                }
            };
            let (n, more) = match done {
                IoStart::Complete(n) => (n as usize, false),
                IoStart::MoreData(n) => (n as usize, true),
                IoStart::Closed => {
                    return Err(LifecycleError::Pipe("peer closed before a reply".to_owned()))
                }
                IoStart::Failed(code) => {
                    return Err(LifecycleError::Pipe(format!("read failed: Win32 error {}", code)))
                }
                IoStart::Pending => return Err(LifecycleError::Pipe("read still pending".to_owned())),
            };
            acc.extend_from_slice(&chunk[..n.min(READ_CHUNK)]);
            if acc.len() > lifecycle::MAX_FRAME_BYTES {
                return Err(LifecycleError::Protocol("reply exceeds the frame bound".to_owned()));
            }
            if more {
                continue;
            }
            return lifecycle::decode_frame(&acc);
        }
    }

    /// The only place `GetOverlappedResult` is called: after
    /// `ERROR_IO_PENDING`. Waits for the operation in `ov` until `deadline`;
    /// on timeout it is cancelled (`CancelIoEx` on this OVERLAPPED) and
    /// drained (`GetOverlappedResult` with wait) so the kernel no longer
    /// references `ov` or the caller's buffers when they go out of scope.
    fn wait_pending(
        &self,
        ov: &OVERLAPPED,
        deadline: Instant,
        what: &str,
    ) -> Result<IoStart, LifecycleError> {
        let w = unsafe { WaitForSingleObject(self.event.raw(), remaining_ms(deadline)) };
        if w != WAIT_OBJECT_0 {
            unsafe {
                CancelIoEx(self.pipe.raw(), Some(ov as *const OVERLAPPED)).ok();
                let mut n = 0u32;
                GetOverlappedResult(self.pipe.raw(), ov, &mut n, true).ok();
            }
            log::debug!("CMEasyRust: {} cancelled (CancelIoEx + drain)", what);
            return Err(if w == WAIT_TIMEOUT {
                LifecycleError::Timeout(what.to_owned())
            } else {
                LifecycleError::Pipe(format!("wait on {} failed", what))
            });
        }
        let mut n = 0u32;
        let r = unsafe { GetOverlappedResult(self.pipe.raw(), ov, &mut n, false) };
        Ok(match r {
            Ok(()) => lifecycle::classify_io_completion(true, 0, n),
            Err(e) => lifecycle::classify_io_completion(false, win32_code(&e), n),
        })
    }
}

fn remaining_ms(deadline: Instant) -> u32 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(u32::MAX as u128) as u32
}
