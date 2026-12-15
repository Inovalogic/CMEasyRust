// CMEasyRust: lifecycle contract of a CM-managed runtime (ABI v1 §7–§9).
//
// This file is platform independent on purpose: object/pipe names, the
// CMEasyRust pipe frame v1 (PID/TID/MsgNum/DataLen hex prefix, opaque Data,
// CRC32 suffix — one frame = one message-mode pipe message), the
// PRE_CONNECT / ACK / NACK / STATUS JSON payloads and the root start-up
// sequence are plain logic that the harness can test. Everything
// that touches Win32 (named kernel objects, the named pipe client, the Stop
// event) lives in `lifecycle_win.rs` behind the two traits defined here.
//
// Scope: Instance / CMHost / Stop are CM-managed request and recovery
// markers used only by the CM roots (`--cm-service`, `--cm-server`), their
// `--server --cm-child` processes and C-Monitor's recovery/terminate logic.
// A manual or stock-style CMEasyRust launch takes no part in them: after
// appid/APP_NAME it behaves stock, and stock IPC owns multi-launch.
//
// Invariants implemented by `run_root_sequence`:
//   - ownership before any write: a CM marker still present (C-Monitor
//     sanitises the old CM tree before a new launch) means BUSY / stale CM
//     lifecycle and the process exits without touching config (nothing is
//     ever killed here);
//   - PRE_CONNECT only after the managed config, the permanent password and
//     a fresh key pair are durably persisted (A5), with the actual id / uuid
//     / public key that `register_pk` will send;
//   - stock network runtime only after the authorization gate (D5 v3): the
//     PRE_CONNECT SEND carries two unnamed events (AuthOK, AuthFAIL) and its
//     framed ACK is only the technical "received, events taken"; the caller
//     then blocks on [Stop, AuthFAIL, AuthOK] (that priority) until C-Monitor
//     signals the server decision. NACK, AuthFAIL, Stop, timeout or any pipe
//     failure is terminal (§9.4), no retry, no second PRE_CONNECT;
//   - `CMRD_BOOTSTRAP_JSON` is stripped after ACK and before the stock
//     runtime, so no child can inherit it (A3).

use hbb_common::log;
use serde::{Deserialize, Serialize};
use std::fmt;

// --- names ------------------------------------------------------------------

/// Scheme version of the named objects and of the pipe (§7, §8.1).
pub const SCHEME: &str = "v1";
/// Wire protocol version carried in every JSON message (§9).
pub const WIRE_VERSION: u32 = 1;

pub fn instance_mutex_name(instance_key: &str) -> String {
    format!("Global\\CMEasyRust_Instance_{SCHEME}_{instance_key}")
}

pub fn cmhost_mutex_name(instance_key: &str) -> String {
    format!("Global\\CMEasyRust_CMHost_{SCHEME}_{instance_key}")
}

pub fn stop_event_name(instance_key: &str) -> String {
    format!("Global\\CMEasyRust_Stop_{SCHEME}_{instance_key}")
}

pub fn preconnect_pipe_name(instance_key: &str) -> String {
    format!("\\\\.\\pipe\\CMEasyRust_CMPreConnect_{SCHEME}_{instance_key}")
}

/// DACLs (§7.2). Instance is readable by authenticated users so that a
/// manual run and C-Monitor can both detect it; CMHost/Stop are SYSTEM only.
pub const SDDL_INSTANCE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)";
pub const SDDL_CM_ONLY: &str = "D:P(A;;GA;;;SY)";

// --- timeouts ---------------------------------------------------------------

/// Client-side bounds (D4v4 framed transport). A SEND (`send_to_pipe`)
/// acquires a pipe instance inside `connect_ms` (`ERROR_PIPE_BUSY` ->
/// `WaitNamedPipe` only within this bound), writes one frame and then reads
/// framed replies until its own correlated reply arrives or `reply_ms`
/// elapses; for PRE_CONNECT that bound covers C-Monitor's BetterDesk
/// authorization round trip. A POST (`post_to_pipe`) never waits for the
/// pipe and never reads a reply; `post_ms` only bounds a pending write so the
/// background sender cannot hang.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Acquiring a pipe instance for a SEND (the server exists before the
    /// root, A7).
    pub connect_ms: u32,
    /// Waiting for the correlated reply of a SEND (PRE_CONNECT, READY).
    pub reply_ms: u32,
    /// Upper bound of one pending POST write.
    pub post_ms: u32,
    /// Blocking wait on the authorization gate after the technical
    /// PRE_CONNECT ACK (C-Monitor decides within its own shorter bound).
    pub auth_ms: u32,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect_ms: 10_000,
            reply_ms: 60_000,
            post_ms: 2_000,
            auth_ms: 60_000,
        }
    }
}

// --- frame v1 (owner amend 2026-10-12) ---------------------------------------
//
//   PID[8 hex] TID[8 hex] MsgNum[8 hex] DataLen[8 hex] Data[DataLen] CRC32[8 hex]
//
// One frame = one message-mode pipe message (one WriteFile). The 32-byte
// prefix and the 8-byte CRC are ASCII hex (writer: 8 uppercase zero-padded
// digits; reader tolerates lowercase). Data is opaque bytes (today UTF-8
// JSON). CRC32 covers everything before the CRC field. MsgNum 0 = POST (no
// reply), non-zero = SEND (the reply carries the same PID/TID/MsgNum).

/// Whole frame bound = one pipe message bound.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Fixed frame overhead: 4 hex fields + trailing CRC.
pub const FRAME_OVERHEAD: usize = 40;
/// Largest Data a frame may carry.
pub const MAX_DATA_BYTES: usize = MAX_FRAME_BYTES - FRAME_OVERHEAD;
/// MsgNum of a POST.
pub const MSGNUM_POST: u32 = 0;

/// One parsed frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub pid: u32,
    pub tid: u32,
    pub msg_num: u32,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn is_post(&self) -> bool {
        self.msg_num == MSGNUM_POST
    }
}

/// CRC32 of the frame (everything except the trailing CRC field).
///
/// Bit-for-bit the C-Monitor `CRC32.CalcCRC32` (source-verified 2026-10-12:
/// table-driven reflected CRC-32, polynomial 0xEDB88320, init 0xFFFFFFFF,
/// final `not`; the Earl F. Glynn table) = CRC-32/ISO-HDLC,
/// check("123456789") = 0xCBF43926. The Delphi side appends/checks it with
/// the existing `MCPUtils.AppendStrCRC32` / `CheckAndRemoveStrCRC32`
/// helpers (8 upper-case hex digits at the end, case-insensitive check);
/// the cross-language vector files (`write_vectors` / Delphi self test)
/// prove the match. Single place to change should the variant ever differ.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// Canonical hex field: 8 uppercase digits, zero padded (`IntToHex(v, 8)`).
pub fn hex8(v: u32) -> [u8; 8] {
    const D: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = D[((v >> (28 - 4 * i)) & 0xF) as usize];
    }
    out
}

/// Parses one 8-digit hex field (upper or lower case).
pub fn parse_hex8(field: &[u8]) -> Option<u32> {
    if field.len() != 8 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in field {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            b'a'..=b'f' => c - b'a' + 10,
            _ => return None,
        };
        v = (v << 4) | d as u32;
    }
    Some(v)
}

/// Builds one frame. Fails only when Data exceeds `MAX_DATA_BYTES`.
pub fn encode_frame(pid: u32, tid: u32, msg_num: u32, data: &[u8]) -> Result<Vec<u8>, LifecycleError> {
    if data.len() > MAX_DATA_BYTES {
        return Err(LifecycleError::Protocol(format!(
            "frame data {} exceeds {} bytes",
            data.len(),
            MAX_DATA_BYTES
        )));
    }
    let mut f = Vec::with_capacity(FRAME_OVERHEAD + data.len());
    f.extend_from_slice(&hex8(pid));
    f.extend_from_slice(&hex8(tid));
    f.extend_from_slice(&hex8(msg_num));
    f.extend_from_slice(&hex8(data.len() as u32));
    f.extend_from_slice(data);
    let crc = crc32(&f);
    f.extend_from_slice(&hex8(crc));
    Ok(f)
}

/// Validates and parses one complete pipe message as a frame, in the owner's
/// order: total bound, minimum length, 4 hex fields, DataLen bound, exact
/// length, CRC over everything before the CRC field. No field of a rejected
/// frame is ever acted upon.
pub fn decode_frame(frame: &[u8]) -> Result<Frame, LifecycleError> {
    let bad = |what: &str| LifecycleError::Protocol(format!("frame rejected: {}", what));
    if frame.len() > MAX_FRAME_BYTES {
        return Err(bad("exceeds 64 KiB"));
    }
    if frame.len() < FRAME_OVERHEAD {
        return Err(bad("shorter than the fixed overhead"));
    }
    let pid = parse_hex8(&frame[0..8]).ok_or_else(|| bad("PID not hex"))?;
    let tid = parse_hex8(&frame[8..16]).ok_or_else(|| bad("TID not hex"))?;
    let msg_num = parse_hex8(&frame[16..24]).ok_or_else(|| bad("MsgNum not hex"))?;
    let data_len = parse_hex8(&frame[24..32]).ok_or_else(|| bad("DataLen not hex"))? as usize;
    if data_len > MAX_DATA_BYTES {
        return Err(bad("DataLen exceeds the bound"));
    }
    if frame.len() != FRAME_OVERHEAD + data_len {
        return Err(bad("length does not match DataLen"));
    }
    let crc_field = parse_hex8(&frame[frame.len() - 8..]).ok_or_else(|| bad("CRC not hex"))?;
    let computed = crc32(&frame[..frame.len() - 8]);
    if crc_field != computed {
        return Err(bad("CRC mismatch"));
    }
    Ok(Frame {
        pid,
        tid,
        msg_num,
        data: frame[32..32 + data_len].to_vec(),
    })
}

/// Per-thread SEND counter: 1..=0xFFFF_FFFF, wrapping back to 1 (0 is the
/// POST value and is never issued). A new thread (new TID) starts again at
/// 1; together with PID and TID the triple is the correlation key.
pub fn next_msg_num(counter: &std::cell::Cell<u32>) -> u32 {
    let next = counter.get().wrapping_add(1);
    let next = if next == MSGNUM_POST { 1 } else { next };
    counter.set(next);
    next
}

thread_local! {
    static SEND_COUNTER: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Next SEND MsgNum of the calling thread.
pub fn thread_msg_num() -> u32 {
    SEND_COUNTER.with(next_msg_num)
}

/// Cross-language vector file (`crc32 <hex-crc> <hex-bytes>` and
/// `frame <hex-frame>` lines; `#` comments). Both sides write their own and
/// check the other's, so a CRC variant mismatch is caught before any pipe
/// traffic.
pub fn vector_inputs() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"123456789".to_vec(),
        b"a".to_vec(),
        br#"{"v":1,"op":"ACK"}"#.to_vec(),
        "{\"v\":1,\"op\":\"STATUS\",\"state\":\"READY\",\"note\":\"\u{10C}\"}".as_bytes().to_vec(),
        vec![0u8, 255, 1, 254, 2, 253],
        vec![b'x'; 8192],
    ]
}

pub fn write_vectors() -> String {
    let mut out = String::from("# CMEasyRust pipe frame v1 vectors (rust)\n");
    for (i, d) in vector_inputs().iter().enumerate() {
        let data_hex = if d.is_empty() { "-".to_owned() } else { to_hex(d) };
        out.push_str(&format!("crc32 {:08X} {}\n", crc32(d), data_hex));
        let pid = 0x0000_1234 + i as u32;
        let tid = 0x0000_5678 + i as u32;
        let msg = [0u32, 1, 0xFFFF_FFFF, 7, 0x0000_0100, 2, 3][i % 7];
        let f = encode_frame(pid, tid, msg, d).unwrap_or_default();
        out.push_str(&format!("frame {}\n", to_hex(&f)));
    }
    out
}

/// Checks a vector file written by the other side. Returns the number of
/// vectors checked, or the first mismatch.
pub fn check_vectors(text: &str) -> Result<usize, String> {
    let mut n = 0usize;
    for (ln, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("crc32") => {
                let crc = parts.next().and_then(|h| parse_hex8(h.as_bytes()));
                // Empty Data is written as "-" so the line keeps three fields.
                let data = match parts.next() {
                    None | Some("-") => Some(Vec::new()),
                    Some(h) => from_hex(h),
                };
                match (crc, data) {
                    (Some(crc), Some(data)) => {
                        if crc32(&data) != crc {
                            return Err(format!(
                                "line {}: crc32 mismatch (ours {:08X}, theirs {:08X})",
                                ln + 1,
                                crc32(&data),
                                crc
                            ));
                        }
                    }
                    _ => return Err(format!("line {}: malformed crc32 vector", ln + 1)),
                }
            }
            Some("frame") => {
                let f = parts.next().and_then(from_hex).ok_or_else(|| format!("line {}: malformed frame vector", ln + 1))?;
                let d = decode_frame(&f).map_err(|e| format!("line {}: {}", ln + 1, e))?;
                let re = encode_frame(d.pid, d.tid, d.msg_num, &d.data).map_err(|e| e.to_string())?;
                if re != f {
                    return Err(format!("line {}: re-encoded frame differs", ln + 1));
                }
            }
            _ => return Err(format!("line {}: unknown vector kind", ln + 1)),
        }
        n += 1;
    }
    Ok(n)
}

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

pub fn from_hex(h: &str) -> Option<Vec<u8>> {
    let h = h.as_bytes();
    if h.len() & 1 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    for pair in h.chunks(2) {
        let hi = parse_hex8(&[b'0', b'0', b'0', b'0', b'0', b'0', b'0', pair[0]])?;
        let lo = parse_hex8(&[b'0', b'0', b'0', b'0', b'0', b'0', b'0', pair[1]])?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

// --- overlapped I/O start (pure; applied by lifecycle_win) -------------------

/// Win32 error codes the pipe client distinguishes, numeric so this module
/// stays platform independent and its rules unit-testable.
pub const WIN32_ERROR_BROKEN_PIPE: u32 = 109;
pub const WIN32_ERROR_NO_DATA: u32 = 232;
pub const WIN32_ERROR_PIPE_NOT_CONNECTED: u32 = 233;
pub const WIN32_ERROR_MORE_DATA: u32 = 234;
pub const WIN32_ERROR_IO_PENDING: u32 = 997;

/// How one overlapped `TransactNamedPipe` / `WriteFile` call started.
///
/// Rule (D4v3): only `Pending` is followed by a wait and then
/// `GetOverlappedResult`; an immediate completion uses the immediate byte
/// count and never consults `GetOverlappedResult`.
#[derive(Debug, PartialEq, Eq)]
pub enum IoStart {
    /// Completed synchronously with success; the byte count is final.
    Complete(u32),
    /// `ERROR_MORE_DATA`: the message continues in the next read. For a
    /// synchronous start the immediate count is not meaningful (Win32
    /// reports 0 for an OVERLAPPED handle) and the chunk is the whole local
    /// buffer; for a completion (`GetOverlappedResult`) the count is exact.
    MoreData(u32),
    /// `ERROR_IO_PENDING`: wait (bounded), then `GetOverlappedResult`.
    Pending,
    /// The server end is gone (broken pipe / not connected / closing).
    Closed,
    /// Any other failure (Win32 error code).
    Failed(u32),
}

/// Classifies the immediate result of an overlapped call: `ok` is the BOOL
/// the API returned, `last_error` the `GetLastError` value when it failed,
/// `immediate` the count written through the byte-count pointer.
pub fn classify_io_start(ok: bool, last_error: u32, immediate: u32) -> IoStart {
    if ok {
        return IoStart::Complete(immediate);
    }
    match last_error {
        WIN32_ERROR_IO_PENDING => IoStart::Pending,
        WIN32_ERROR_MORE_DATA => IoStart::MoreData(immediate),
        WIN32_ERROR_BROKEN_PIPE | WIN32_ERROR_PIPE_NOT_CONNECTED | WIN32_ERROR_NO_DATA => {
            IoStart::Closed
        }
        other => IoStart::Failed(other),
    }
}

/// How a pending operation finished (`GetOverlappedResult` after the wait).
pub fn classify_io_completion(ok: bool, last_error: u32, transferred: u32) -> IoStart {
    match classify_io_start(ok, last_error, transferred) {
        // `GetOverlappedResult` never reports pending for a signalled event.
        IoStart::Pending => IoStart::Failed(WIN32_ERROR_IO_PENDING),
        other => other,
    }
}

/// Upper bound of one JSON payload = the frame Data bound.
pub const MAX_MESSAGE_BYTES: usize = MAX_DATA_BYTES;

// --- wire form --------------------------------------------------------------

/// Wire form of an event HANDLE value of this process (D5 v3 §2.1): exactly
/// 16 uppercase hex digits of the zero-extended 64-bit value. Never a JSON
/// number (32-bit Delphi 6 / 64-bit Rust), never binary. Windows keeps
/// handle values within 32 significant bits, so the receiver rejects
/// anything above `0xFFFF_FFFF` instead of truncating.
pub fn handle_wire(raw: u64) -> String {
    format!("{:016X}", raw)
}

/// Parses the wire form; `None` for anything but 16 hex digits, zero or a
/// value above 32 significant bits (the same rule as the C-Monitor side).
pub fn parse_handle_wire(s: &str) -> Option<u64> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u64::from_str_radix(s, 16).ok()?;
    if v == 0 || v > 0xFFFF_FFFF {
        return None;
    }
    Some(v)
}

/// Child -> C-Monitor, exactly once per CM root (§9.1, §9.3).
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct PreConnect {
    pub v: u32,
    pub op: String,
    /// Actual RustDesk peer id (never QueryID).
    pub id: String,
    /// base64 of the exact bytes `hbb_common::get_uuid()` returns.
    pub uuid: String,
    /// base64 of the public key bytes (`Config::get_key_pair().1`); opaque
    /// for C-Monitor, forwarded unchanged to the CM Server.
    pub pk: String,
    /// `handle_wire` of the AuthOK event (D5 v3 §2.1), valid in this process.
    pub auth_ok_handle: String,
    /// `handle_wire` of the AuthFAIL event.
    pub auth_fail_handle: String,
}

impl PreConnect {
    pub fn new(id: &str, uuid: &[u8], pk: &[u8], auth_ok_handle: &str, auth_fail_handle: &str) -> PreConnect {
        PreConnect {
            v: WIRE_VERSION,
            op: "PRE_CONNECT".to_owned(),
            id: id.to_owned(),
            uuid: b64(uuid),
            pk: b64(pk),
            auth_ok_handle: auth_ok_handle.to_owned(),
            auth_fail_handle: auth_fail_handle.to_owned(),
        }
    }

    /// One JSON object = one pipe message (no delimiter).
    pub fn to_message(&self) -> Result<String, LifecycleError> {
        to_message(self)
    }
}

/// Runtime state report, best effort, after ACK (§9.1, §9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusState {
    Ready,
    Connected,
    Closed,
}

impl StatusState {
    pub fn as_str(self) -> &'static str {
        match self {
            StatusState::Ready => "READY",
            StatusState::Connected => "CONNECTED",
            StatusState::Closed => "CLOSED",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Status {
    pub v: u32,
    pub op: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// CONNECTED only (owner 2026-12-12): the peer that passed stock
    /// authorization. Absent (never `null`) on every other STATUS; `note`
    /// stays the text it always was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<Peer>,
}

impl Status {
    pub fn new(state: StatusState, note: Option<&str>) -> Status {
        Status {
            v: WIRE_VERSION,
            op: "STATUS".to_owned(),
            state: state.as_str().to_owned(),
            note: note.map(str::to_owned),
            peer: None,
        }
    }

    /// CONNECTED with its peer.
    pub fn connected(peer: Peer) -> Status {
        Status {
            peer: Some(peer),
            ..Status::new(StatusState::Connected, None)
        }
    }

    pub fn to_message(&self) -> Result<String, LifecycleError> {
        to_message(self)
    }
}

/// The peer of a CONNECTED, wire version 1: a JSON object with string
/// members `kind` (remote / file_transfer / port_forward / view_camera /
/// terminal - the stock connection type), `id` and `name` (`my_id` and
/// `my_name` of the stock `LoginRequest`: self-reported by the client and
/// unverified - information for the customer and the log, never an
/// authorization or a trusted identity). A member the client did not
/// provide stays "" and a member missing on the wire reads as "";
/// member order carries no meaning, a receiver tolerates unknown members,
/// and a new optional member needs no wire version change. The receiver
/// (C-Monitor) keeps the STATUS and ignores a `peer` that is not an object.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct Peer {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
}

impl Peer {
    /// Control characters are dropped and every member is bounded (16 / 32 /
    /// 64 characters), so the frame stays small whatever the client sends.
    pub fn new(kind: &str, id: &str, name: &str) -> Peer {
        Peer {
            kind: peer_member(kind, 16),
            id: peer_member(id, 32),
            name: peer_member(name, 64),
        }
    }
}

/// One member of the peer: trimmed, control characters and the invisible
/// formatting characters that can disguise a name removed, at most `max`
/// characters.
fn peer_member(s: &str, max: usize) -> String {
    let kept: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .take(max)
        .collect();
    kept.trim_end().to_owned()
}

/// Characters that are invisible or reorder what the reader sees - bidi
/// controls (U+061C, U+200E, U+200F, U+202A..U+202E, U+2066..U+2069),
/// zero-width space and word joiner, the line and paragraph separators,
/// the byte order mark and the Mongolian vowel separator. ZWNJ / ZWJ stay:
/// they are part of Indic and Arabic text and of emoji sequences, and the
/// Slovak, Czech, CJK and non-BMP letters are not touched.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{FEFF}'
            | '\u{180E}'
    )
}

/// Observability log line (POST only, §15/§28 of the D4v4 amend).
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub v: u32,
    pub op: String,
    pub level: String,
    pub msg: String,
}

impl LogLine {
    /// `msg` is truncated to 4 KiB so a LOG can never approach the frame
    /// bound.
    pub fn new(level: &str, msg: &str) -> LogLine {
        let mut m = msg.to_owned();
        if m.len() > 4096 {
            let mut cut = 4096;
            while !m.is_char_boundary(cut) {
                cut -= 1;
            }
            m.truncate(cut);
        }
        LogLine {
            v: WIRE_VERSION,
            op: "LOG".to_owned(),
            level: level.to_owned(),
            msg: m,
        }
    }

    pub fn to_message(&self) -> Result<String, LifecycleError> {
        to_message(self)
    }
}

/// C-Monitor -> child (§9.2).
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Ack,
    Nack { desc: String },
}

#[derive(Deserialize)]
struct ReplyWire {
    v: u32,
    op: String,
    #[serde(default)]
    desc: Option<String>,
    // Unknown fields are ignored (forward compatible).
}

/// Parses one reply message (exactly one pipe message, no framing bytes).
pub fn parse_reply(message: &[u8]) -> Result<Reply, LifecycleError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(LifecycleError::Protocol(
            "reply exceeds the message size bound".to_owned(),
        ));
    }
    let wire: ReplyWire = serde_json::from_slice(message)
        .map_err(|e| LifecycleError::Protocol(format!("malformed reply: {}", e)))?;
    if wire.v != WIRE_VERSION {
        return Err(LifecycleError::Protocol(format!(
            "unsupported reply version {}",
            wire.v
        )));
    }
    match wire.op.as_str() {
        "ACK" => Ok(Reply::Ack),
        "NACK" => Ok(Reply::Nack {
            desc: wire.desc.unwrap_or_default(),
        }),
        other => Err(LifecycleError::Protocol(format!(
            "unexpected reply op {:?}",
            other
        ))),
    }
}

fn to_message<T: Serialize>(v: &T) -> Result<String, LifecycleError> {
    let s = serde_json::to_string(v)
        .map_err(|e| LifecycleError::Protocol(format!("cannot encode message: {}", e)))?;
    if s.len() > MAX_MESSAGE_BYTES {
        return Err(LifecycleError::Protocol(
            "message exceeds the size bound".to_owned(),
        ));
    }
    Ok(s)
}

fn b64(bytes: &[u8]) -> String {
    use hbb_common::base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

// --- errors -----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// Another top-level runtime for this appid exists (Instance or CMHost
    /// already present). Nothing was touched.
    Busy(String),
    /// Kernel object creation failed for another reason.
    Object(String),
    /// The C-Monitor pipe does not exist (no server listens; for READY
    /// this means C-Monitor is gone and nothing retries).
    NoPipe,
    /// Pipe connect, write or read failure.
    Pipe(String),
    /// Bound elapsed (connect, write or reply).
    Timeout(String),
    /// Malformed or unexpected message.
    Protocol(String),
    /// C-Monitor refused the request.
    Nack(String),
    /// Authorization gate closed: AuthFAIL, Stop or a wait failure (D5 v3).
    Denied(String),
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LifecycleError::Busy(s) => write!(f, "busy: {}", s),
            LifecycleError::Object(s) => write!(f, "kernel object: {}", s),
            LifecycleError::NoPipe => write!(f, "pipe: does not exist"),
            LifecycleError::Pipe(s) => write!(f, "pipe: {}", s),
            LifecycleError::Timeout(s) => write!(f, "timeout: {}", s),
            LifecycleError::Protocol(s) => write!(f, "protocol: {}", s),
            LifecycleError::Nack(s) => write!(f, "nack: {}", s),
            LifecycleError::Denied(s) => write!(f, "denied: {}", s),
        }
    }
}

// --- root sequence ----------------------------------------------------------

/// Stage at which the root sequence failed; maps to the process exit code
/// C-Monitor sees (identity = 2 and bootstrap = 3 are raised elsewhere).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Ownership,
    Bootstrap,
    KeyPair,
    PeerId,
    PreConnect,
}

impl Stage {
    pub fn exit_code(self) -> i32 {
        match self {
            Stage::Bootstrap => 3,
            Stage::Ownership => 4,
            Stage::KeyPair => 5,
            Stage::PeerId => 5,
            Stage::PreConnect => 6,
        }
    }
}

#[derive(Debug)]
pub struct RootFailure {
    pub stage: Stage,
    pub reason: String,
}

impl fmt::Display for RootFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.stage, self.reason)
    }
}

/// Platform side of the lifecycle (Win32 in production, mocks in tests).
pub trait Platform {
    /// Handles that keep the Instance/CMHost markers and the Stop event
    /// alive for the lifetime of the root.
    type Ownership;

    /// Creates Instance, CMHost and Stop for this instance key. Must return
    /// `LifecycleError::Busy` when Instance or CMHost already exist.
    fn claim_cm_root(&self, instance_key: &str) -> Result<Self::Ownership, LifecycleError>;

    /// One PRE_CONNECT SEND: acquire an instance, write the framed message,
    /// return the Data of the correlated reply frame (bounded by `t`). The
    /// reply is only the technical ACK/NACK (D5 v3).
    fn preconnect(
        &self,
        instance_key: &str,
        message: &str,
        t: &Timeouts,
    ) -> Result<Vec<u8>, LifecycleError>;

    /// The two unnamed, non-signalled events of one PRE_CONNECT attempt
    /// (AuthOK, AuthFAIL); dropped = closed (D5 v3 §2.1).
    type AuthGate;

    fn create_auth_gate(&self) -> Result<Self::AuthGate, LifecycleError>;

    /// `(auth_ok_handle, auth_fail_handle)` in `handle_wire` form, as this
    /// process sees them.
    fn auth_gate_wire(&self, gate: &Self::AuthGate) -> (String, String);

    /// After the technical ACK: blocks on [Stop, AuthFAIL, AuthOK] with that
    /// priority for `t.auth_ms`. `Ok(())` only for AuthOK with Stop still
    /// clear; AuthFAIL, Stop, timeout and wait errors are `Err` (fail
    /// closed). Consumes the gate (handles closed on every path).
    fn wait_authorization(
        &self,
        ownership: &Self::Ownership,
        gate: Self::AuthGate,
        t: &Timeouts,
    ) -> Result<(), LifecycleError>;
}

/// Installation side (stock config / crypto in production, mocks in tests).
pub trait Installation {
    /// Managed config + hard policy + permanent password, all durable
    /// (`bootstrap::run`).
    fn apply_bootstrap(&self) -> Result<(), String>;
    /// Fresh key pair, durable; returns the public key bytes.
    fn renew_key_pair(&self) -> Result<Vec<u8>, String>;
    /// Actual peer id, durable.
    fn peer_id(&self) -> Result<String, String>;
    /// Exact bytes `register_pk` will carry as uuid.
    fn uuid(&self) -> Vec<u8>;
    /// Removes `CMRD_BOOTSTRAP_JSON` from the process environment.
    fn strip_env(&self);
}

/// The CM root start-up sequence after identity (A4). On success the
/// returned ownership must be kept alive by the caller for the whole
/// runtime; the caller then enters the stock runtime.
pub fn run_root_sequence<P: Platform, I: Installation>(
    instance_key: &str,
    platform: &P,
    inst: &I,
    t: &Timeouts,
) -> Result<P::Ownership, RootFailure> {
    let fail = |stage: Stage, reason: String| RootFailure { stage, reason };

    let ownership = platform
        .claim_cm_root(instance_key)
        .map_err(|e| fail(Stage::Ownership, e.to_string()))?;
    log::info!("CMEasyRust: lifecycle ownership claimed");

    inst.apply_bootstrap()
        .map_err(|e| fail(Stage::Bootstrap, e))?;

    let pk = inst.renew_key_pair().map_err(|e| fail(Stage::KeyPair, e))?;
    // uuid may fall back to the public key (hbb_common lib.rs:373), so it is
    // read only after the key pair is durable.
    let uuid = inst.uuid();
    let id = inst.peer_id().map_err(|e| fail(Stage::PeerId, e))?;

    // D5 v3: the gate exists before the message is built; its handle values
    // travel inside PRE_CONNECT, C-Monitor duplicates them (exact root PID)
    // and signals exactly one of them with the CM Server decision.
    let gate = platform
        .create_auth_gate()
        .map_err(|e| fail(Stage::PreConnect, e.to_string()))?;
    let (ok_wire, fail_wire) = platform.auth_gate_wire(&gate);
    let message = PreConnect::new(&id, &uuid, &pk, &ok_wire, &fail_wire)
        .to_message()
        .map_err(|e| fail(Stage::PreConnect, e.to_string()))?;
    log::info!(
        "CMEasyRust: PRE_CONNECT id={} (uuid/pk {} / {} bytes)",
        id,
        uuid.len(),
        pk.len()
    );
    let reply = platform
        .preconnect(instance_key, &message, t)
        .map_err(|e| fail(Stage::PreConnect, e.to_string()))?;
    match parse_reply(&reply).map_err(|e| fail(Stage::PreConnect, e.to_string()))? {
        Reply::Ack => {}
        Reply::Nack { desc } => {
            return Err(fail(
                Stage::PreConnect,
                LifecycleError::Nack(desc).to_string(),
            ))
        }
    }
    // Technical ACK only: "received, events taken". The authorization
    // barrier is the gate; the stock runtime starts after AuthOK and never
    // after the ACK alone.
    log::info!("CMEasyRust: PRE_CONNECT accepted, waiting for authorization");
    platform
        .wait_authorization(&ownership, gate, t)
        .map_err(|e| fail(Stage::PreConnect, e.to_string()))?;
    log::info!("CMEasyRust: PRE_CONNECT authorized");

    inst.strip_env();
    Ok(ownership)
}

// --- tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // LC-N1
    #[test]
    fn names_derive_from_instance_key() {
        assert_eq!(
            instance_mutex_name("ACME_1"),
            "Global\\CMEasyRust_Instance_v1_ACME_1"
        );
        assert_eq!(
            cmhost_mutex_name("ACME_1"),
            "Global\\CMEasyRust_CMHost_v1_ACME_1"
        );
        assert_eq!(
            stop_event_name("ACME_1"),
            "Global\\CMEasyRust_Stop_v1_ACME_1"
        );
        assert_eq!(
            preconnect_pipe_name("ACME_1"),
            "\\\\.\\pipe\\CMEasyRust_CMPreConnect_v1_ACME_1"
        );
        // Empty appid: InstanceKey is empty verbatim.
        assert_eq!(instance_mutex_name(""), "Global\\CMEasyRust_Instance_v1_");
    }

    // LC-W1
    #[test]
    fn preconnect_message_is_v1_json_with_base64_fields() {
        let msg = PreConnect::new(
            "123456789",
            &[0u8, 1, 2, 255],
            b"pk-bytes",
            "000000000000012C",
            "0000000000000130",
        )
        .to_message()
        .unwrap();
        // One JSON object = one pipe message: no delimiter of any kind.
        assert!(!msg.contains('\n') && !msg.contains('\r'));
        assert!(msg.starts_with('{') && msg.ends_with('}'));
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["op"], "PRE_CONNECT");
        assert_eq!(v["id"], "123456789");
        assert_eq!(v["uuid"], "AAEC/w==");
        assert_eq!(v["pk"], "cGstYnl0ZXM=");
        // D5 v3: the gate handles are strings, never JSON numbers.
        assert_eq!(v["auth_ok_handle"], "000000000000012C");
        assert_eq!(v["auth_fail_handle"], "0000000000000130");
        assert!(v["auth_ok_handle"].is_string());
        assert!(
            v.get("appid").is_none(),
            "appid is not part of the wire form"
        );
    }

    // LC-W5: handle wire form (D5 v3 §2.1), identical rule on both sides.
    #[test]
    fn handle_wire_form_and_parse() {
        assert_eq!(handle_wire(0x12C), "000000000000012C");
        assert_eq!(handle_wire(0xFFFF_FFFF), "00000000FFFFFFFF");
        assert_eq!(parse_handle_wire("000000000000012C"), Some(0x12C));
        assert_eq!(parse_handle_wire("000000000000012c"), Some(0x12C));
        assert_eq!(parse_handle_wire("00000000FFFFFFFF"), Some(0xFFFF_FFFF));
        // not 16 digits, not hex, zero, above 32 significant bits
        assert_eq!(parse_handle_wire("12C"), None);
        assert_eq!(parse_handle_wire("0000000000000012C"), None);
        assert_eq!(parse_handle_wire("00000000000001ZC"), None);
        assert_eq!(parse_handle_wire("0000000000000000"), None);
        assert_eq!(parse_handle_wire("0000000100000000"), None);
        assert_eq!(parse_handle_wire("FFFFFFFFFFFFFFFF"), None);
        assert_eq!(parse_handle_wire(""), None);
    }

    // LC-W2
    #[test]
    fn status_message_omits_absent_note() {
        let s = Status::new(StatusState::Ready, None).to_message().unwrap();
        assert_eq!(s, "{\"v\":1,\"op\":\"STATUS\",\"state\":\"READY\"}");
        let s = Status::new(StatusState::Closed, Some("stop"))
            .to_message()
            .unwrap();
        assert!(s.contains("\"note\":\"stop\""));
        assert!(s.contains("\"state\":\"CLOSED\""));
    }

    // LC-W4: CONNECTED carries the peer as a JSON object member; members cleaned and bounded
    #[test]
    fn connected_peer_object() {
        let peer = Peer::new("remote", "123456789", "Jozef Novak");
        let s = Status::connected(peer.clone()).to_message().unwrap();
        assert_eq!(
            s,
            "{\"v\":1,\"op\":\"STATUS\",\"state\":\"CONNECTED\",\"peer\":{\"kind\":\"remote\",\"id\":\"123456789\",\"name\":\"Jozef Novak\"}}"
        );
        // a real object, next to an absent note
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(v["peer"].is_object());
        assert!(v.get("note").is_none());
        assert_eq!(v["peer"]["name"], "Jozef Novak");
        // control characters dropped, surrounding blanks trimmed, Unicode kept
        assert_eq!(
            Peer::new("file_transfer", " 12\r\n34 ", "\tJo\u{1F}žko \u{7F}"),
            Peer {
                kind: "file_transfer".to_owned(),
                id: "1234".to_owned(),
                name: "Jožko".to_owned()
            }
        );
        // bidi overrides / isolates, zero-width space, word joiner, BOM and the
        // line separators go; Czech letters, CJK, a ZWJ emoji sequence and ZWNJ stay
        assert_eq!(
            Peer::new(
                "remote",
                "\u{202E}987\u{202C}\u{200B}",
                "\u{FEFF}Příliš \u{2066}žluťoučký\u{2069} 東京 👨\u{200D}👩\u{200D}👧 a\u{200C}b\u{2028}\u{2060}"
            ),
            Peer {
                kind: "remote".to_owned(),
                id: "987".to_owned(),
                name: "Příliš žluťoučký 東京 👨\u{200D}👩\u{200D}👧 a\u{200C}b".to_owned()
            }
        );
        // bounds: kind 16, id 32, name 64 characters (not bytes)
        let long = "x".repeat(100);
        let p = Peer::new(&long, &long, &long);
        assert_eq!((p.kind.len(), p.id.len(), p.name.len()), (16, 32, 64));
        let wide = "ž".repeat(70);
        assert_eq!(Peer::new("remote", "1", &wide).name, "ž".repeat(64));
        // a member the client did not provide stays empty, nothing is invented
        assert_eq!(
            Status::connected(Peer::new("remote", "", "")).to_message().unwrap(),
            "{\"v\":1,\"op\":\"STATUS\",\"state\":\"CONNECTED\",\"peer\":{\"kind\":\"remote\",\"id\":\"\",\"name\":\"\"}}"
        );
        // every other STATUS has no peer member at all
        assert!(!Status::new(StatusState::Closed, Some("operator"))
            .to_message()
            .unwrap()
            .contains("peer"));
    }

    // LC-W5: the peer on the wire - Unicode (Slovak, CJK, outside the BMP), JSON-significant
    // characters, round trip, and the frame bound for the largest peer
    #[test]
    fn connected_peer_wire_unicode_and_bound() {
        let peer = Peer::new("terminal", "東京-1", "Jožko \"Žďár\" \\ 😀 /");
        let s = Status::connected(peer.clone()).to_message().unwrap();
        // serde escapes the quote and the backslash, keeps UTF-8 raw
        assert!(s.contains("\"name\":\"Jožko \\\"Žďár\\\" \\\\ 😀 /\""));
        assert!(s.contains("\"id\":\"東京-1\""));
        let back: Status = serde_json::from_str(&s).unwrap();
        assert_eq!(back.peer, Some(peer));
        assert_eq!(back.note, None);
        // the largest peer the bounds allow, in 4-byte characters, is a small frame
        let four = "\u{1D11E}";
        let p = Peer::new(&four.repeat(16), &four.repeat(32), &four.repeat(64));
        assert_eq!(p.name.chars().count(), 64);
        let s = Status::connected(p).to_message().unwrap();
        assert!(s.len() < 600, "{}", s.len());
        assert!(s.len() <= MAX_MESSAGE_BYTES);
    }

    // LC-W6: reading a STATUS - peer absent or null, object in any member order, unknown and
    // missing members; note untouched by the peer
    #[test]
    fn status_peer_deserialization() {
        let read = |j: &str| serde_json::from_str::<Status>(j).unwrap();
        let s = read("{\"v\":1,\"op\":\"STATUS\",\"state\":\"READY\"}");
        assert_eq!((s.note, s.peer), (None, None));
        let s = read(
            "{\"v\":1,\"op\":\"STATUS\",\"state\":\"CLOSED\",\"note\":\"operator\",\"peer\":null}",
        );
        assert_eq!((s.note.as_deref(), s.peer), (Some("operator"), None));
        let expected = Some(Peer {
            kind: "remote".to_owned(),
            id: "1".to_owned(),
            name: "n".to_owned(),
        });
        let s = read("{\"v\":1,\"op\":\"STATUS\",\"state\":\"CONNECTED\",\"peer\":{\"name\":\"n\",\"id\":\"1\",\"kind\":\"remote\"}}");
        assert_eq!(s.peer, expected);
        // unknown members are tolerated, a missing member reads as empty
        let s = read("{\"v\":1,\"op\":\"STATUS\",\"state\":\"CONNECTED\",\"peer\":{\"kind\":\"remote\",\"version\":\"1.5.2\",\"encrypted\":true,\"x\":{\"y\":[1,2]}}}");
        assert_eq!(
            s.peer,
            Some(Peer {
                kind: "remote".to_owned(),
                id: String::new(),
                name: String::new(),
            })
        );
    }

    // LC-W3
    #[test]
    fn reply_parsing() {
        assert_eq!(
            parse_reply(b"{\"v\":1,\"op\":\"ACK\"}").unwrap(),
            Reply::Ack
        );
        assert_eq!(
            parse_reply(b"{\"v\":1,\"op\":\"ACK\",\"extra\":true}").unwrap(),
            Reply::Ack
        );
        assert_eq!(
            parse_reply(b"{\"v\":1,\"op\":\"NACK\",\"desc\":\"denied\"}").unwrap(),
            Reply::Nack {
                desc: "denied".to_owned()
            }
        );
        assert_eq!(
            parse_reply(b"{\"v\":1,\"op\":\"NACK\"}").unwrap(),
            Reply::Nack {
                desc: String::new()
            }
        );
        assert!(matches!(
            parse_reply(b"{\"v\":2,\"op\":\"ACK\"}"),
            Err(LifecycleError::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(b"{\"v\":1,\"op\":\"STATUS\"}"),
            Err(LifecycleError::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(b"not json"),
            Err(LifecycleError::Protocol(_))
        ));
        assert!(matches!(parse_reply(b""), Err(LifecycleError::Protocol(_))));
    }

    // LC-W4: the message bound is total bytes of one pipe message, enforced
    // on both the encode and the parse side.
    #[test]
    fn message_bound_is_total_bytes() {
        let mut big = Vec::with_capacity(MAX_MESSAGE_BYTES + 1);
        big.extend_from_slice(b"{\"v\":1,\"op\":\"ACK\",\"pad\":\"");
        while big.len() < MAX_MESSAGE_BYTES - 1 {
            big.push(b'x');
        }
        big.extend_from_slice(b"\"}");
        assert_eq!(big.len(), MAX_MESSAGE_BYTES + 1);
        assert!(matches!(
            parse_reply(&big),
            Err(LifecycleError::Protocol(_))
        ));
        // Exactly at the bound parses.
        let at = &big[..];
        let mut at_bound = at[..MAX_MESSAGE_BYTES - 2].to_vec();
        at_bound.extend_from_slice(b"\"}");
        assert_eq!(at_bound.len(), MAX_MESSAGE_BYTES);
        assert_eq!(parse_reply(&at_bound).unwrap(), Reply::Ack);
        // Encode side: a STATUS note that would exceed the bound is refused.
        let note = "n".repeat(MAX_MESSAGE_BYTES);
        assert!(matches!(
            Status::new(StatusState::Ready, Some(&note)).to_message(),
            Err(LifecycleError::Protocol(_))
        ));
    }

    // LC-IO1: immediate completion uses the immediate count (no
    // GetOverlappedResult), only ERROR_IO_PENDING leads to a wait.
    #[test]
    fn overlapped_start_rules() {
        assert_eq!(classify_io_start(true, 0, 17), IoStart::Complete(17));
        // A stale last error must not matter when the call succeeded.
        assert_eq!(
            classify_io_start(true, WIN32_ERROR_IO_PENDING, 5),
            IoStart::Complete(5)
        );
        assert_eq!(
            classify_io_start(false, WIN32_ERROR_IO_PENDING, 0),
            IoStart::Pending
        );
        assert_eq!(
            classify_io_start(false, WIN32_ERROR_MORE_DATA, 0),
            IoStart::MoreData(0)
        );
        for e in [
            WIN32_ERROR_BROKEN_PIPE,
            WIN32_ERROR_PIPE_NOT_CONNECTED,
            WIN32_ERROR_NO_DATA,
        ] {
            assert_eq!(classify_io_start(false, e, 0), IoStart::Closed);
        }
        assert_eq!(classify_io_start(false, 5, 0), IoStart::Failed(5));
    }

    // LC-IO2: completion of a pending operation.
    #[test]
    fn overlapped_completion_rules() {
        assert_eq!(classify_io_completion(true, 0, 18), IoStart::Complete(18));
        assert_eq!(
            classify_io_completion(false, WIN32_ERROR_MORE_DATA, 8192),
            IoStart::MoreData(8192)
        );
        assert_eq!(
            classify_io_completion(false, WIN32_ERROR_BROKEN_PIPE, 0),
            IoStart::Closed
        );
        assert_eq!(
            classify_io_completion(false, WIN32_ERROR_IO_PENDING, 0),
            IoStart::Failed(WIN32_ERROR_IO_PENDING)
        );
    }

    // LC-T1: client bounds (D4v4).
    #[test]
    fn client_timeouts() {
        let t = Timeouts::default();
        assert_eq!((t.connect_ms, t.reply_ms, t.post_ms), (10_000, 60_000, 2_000));
    }

    // --- frame v1 (FR-*) ---

    #[test]
    fn fr_crc32_known_values() {
        // CRC-32/ISO-HDLC check values (provisional variant, see crc32 doc).
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32(b"abc"), 0x3524_41C2);
    }

    #[test]
    fn fr_hex_fields() {
        assert_eq!(&hex8(0), b"00000000");
        assert_eq!(&hex8(0xDEADBEEF), b"DEADBEEF");
        assert_eq!(parse_hex8(b"deadbeef"), Some(0xDEADBEEF));
        assert_eq!(parse_hex8(b"DEADBEEF"), Some(0xDEADBEEF));
        assert_eq!(parse_hex8(b"DEADBEE"), None);
        assert_eq!(parse_hex8(b"DEADBEEG"), None);
    }

    #[test]
    fn fr_encode_decode_empty_and_json() {
        let f = encode_frame(0x1234, 0x5678, 0, b"").unwrap();
        assert_eq!(f.len(), FRAME_OVERHEAD);
        assert_eq!(&f[..32], b"00001234000056780000000000000000");
        let d = decode_frame(&f).unwrap();
        assert_eq!(d, Frame { pid: 0x1234, tid: 0x5678, msg_num: 0, data: vec![] });
        assert!(d.is_post());

        let json = "{\"v\":1,\"op\":\"STATUS\",\"state\":\"READY\",\"note\":\"\u{10C}\"}";
        let f = encode_frame(0xFFFF_FFFF, 1, 1, json.as_bytes()).unwrap();
        // DataLen = UTF-8 bytes, not characters.
        assert_eq!(parse_hex8(&f[24..32]).unwrap() as usize, json.len());
        let d = decode_frame(&f).unwrap();
        assert_eq!(d.data, json.as_bytes());
        assert_eq!(d.msg_num, 1);
        assert!(!d.is_post());
    }

    #[test]
    fn fr_msgnum_values() {
        for m in [0u32, 1, 0xFFFF_FFFF] {
            let f = encode_frame(7, 8, m, b"x").unwrap();
            assert_eq!(decode_frame(&f).unwrap().msg_num, m);
        }
    }

    #[test]
    fn fr_counter_wrap_skips_zero() {
        let c = std::cell::Cell::new(0u32);
        assert_eq!(next_msg_num(&c), 1);
        assert_eq!(next_msg_num(&c), 2);
        c.set(0xFFFF_FFFE);
        assert_eq!(next_msg_num(&c), 0xFFFF_FFFF);
        assert_eq!(next_msg_num(&c), 1);
        // Each thread has its own sequence starting at 1.
        let h = std::thread::spawn(|| (thread_msg_num(), thread_msg_num()));
        assert_eq!(h.join().unwrap(), (1, 2));
        assert_eq!(thread_msg_num(), 1);
    }

    #[test]
    fn fr_rejections() {
        let good = encode_frame(1, 2, 3, b"hello").unwrap();
        let rej = |f: &[u8]| matches!(decode_frame(f), Err(LifecycleError::Protocol(_)));

        let mut bad_hex = good.clone();
        bad_hex[3] = b'G';
        assert!(rej(&bad_hex), "bad hex");

        let mut short = good.clone();
        short[31] = b'4'; // DataLen 4 < 5
        assert!(rej(&short), "DataLen short");
        let mut long = good.clone();
        long[31] = b'6';
        assert!(rej(&long), "DataLen long");

        assert!(rej(&good[..good.len() - 1]), "truncated");
        let mut extra = good.clone();
        extra.push(b'!');
        assert!(rej(&extra), "extra byte");
        assert!(rej(&good[..FRAME_OVERHEAD - 1]), "below overhead");

        let mut crc = good.clone();
        let n = crc.len();
        crc[n - 1] = if crc[n - 1] == b'0' { b'1' } else { b'0' };
        assert!(rej(&crc), "CRC mismatch");

        // Bit flips in every prefix field and in Data are caught by the CRC.
        for idx in [0usize, 9, 17, 25, 34] {
            let mut flip = good.clone();
            flip[idx] ^= 0x01;
            assert!(rej(&flip), "bit flip at {}", idx);
        }
    }

    #[test]
    fn fr_size_bounds() {
        let max = vec![b'd'; MAX_DATA_BYTES];
        let f = encode_frame(1, 1, 1, &max).unwrap();
        assert_eq!(f.len(), MAX_FRAME_BYTES);
        assert_eq!(decode_frame(&f).unwrap().data.len(), MAX_DATA_BYTES);

        let over = vec![b'd'; MAX_DATA_BYTES + 1];
        assert!(matches!(encode_frame(1, 1, 1, &over), Err(LifecycleError::Protocol(_))));
        let mut too_long = f.clone();
        too_long.push(b'x');
        assert_eq!(too_long.len(), MAX_FRAME_BYTES + 1);
        assert!(matches!(decode_frame(&too_long), Err(LifecycleError::Protocol(_))));
    }

    #[test]
    fn fr_vectors_roundtrip() {
        let text = write_vectors();
        assert_eq!(check_vectors(&text).unwrap(), 2 * vector_inputs().len());
        assert!(check_vectors("crc32 00000001 41").is_err());
    }

    // --- root sequence mocks ---

    #[derive(Default)]
    struct Calls(RefCell<Vec<&'static str>>);
    impl Calls {
        fn push(&self, s: &'static str) {
            self.0.borrow_mut().push(s);
        }
        fn list(&self) -> Vec<&'static str> {
            self.0.borrow().clone()
        }
    }

    struct MockPlatform<'a> {
        calls: &'a Calls,
        claim: Result<(), LifecycleError>,
        reply: Result<Vec<u8>, LifecycleError>,
        auth: Result<(), LifecycleError>,
        seen_message: RefCell<Option<String>>,
    }
    /// Mock gate: records drop so the tests can prove the handles are
    /// released on every path.
    struct MockGate<'a>(&'a Calls);
    impl Drop for MockGate<'_> {
        fn drop(&mut self) {
            self.0.push("gate-closed");
        }
    }
    impl<'a> Platform for MockPlatform<'a> {
        type Ownership = &'static str;
        type AuthGate = MockGate<'a>;
        fn claim_cm_root(&self, key: &str) -> Result<&'static str, LifecycleError> {
            assert_eq!(key, "K");
            self.calls.push("claim");
            self.claim.clone().map(|_| "owned")
        }
        fn preconnect(
            &self,
            key: &str,
            message: &str,
            _t: &Timeouts,
        ) -> Result<Vec<u8>, LifecycleError> {
            assert_eq!(key, "K");
            self.calls.push("preconnect");
            *self.seen_message.borrow_mut() = Some(message.to_owned());
            self.reply.clone()
        }
        fn create_auth_gate(&self) -> Result<MockGate<'a>, LifecycleError> {
            self.calls.push("gate");
            Ok(MockGate(self.calls))
        }
        fn auth_gate_wire(&self, _gate: &MockGate<'a>) -> (String, String) {
            (handle_wire(0x12C), handle_wire(0x130))
        }
        fn wait_authorization(
            &self,
            own: &&'static str,
            gate: MockGate<'a>,
            _t: &Timeouts,
        ) -> Result<(), LifecycleError> {
            assert_eq!(*own, "owned");
            self.calls.push("wait-auth");
            drop(gate);
            self.auth.clone()
        }
    }

    struct MockInst<'a> {
        calls: &'a Calls,
        bootstrap: Result<(), String>,
        keypair: Result<Vec<u8>, String>,
        id: Result<String, String>,
    }
    impl<'a> Installation for MockInst<'a> {
        fn apply_bootstrap(&self) -> Result<(), String> {
            self.calls.push("bootstrap");
            self.bootstrap.clone()
        }
        fn renew_key_pair(&self) -> Result<Vec<u8>, String> {
            self.calls.push("keypair");
            self.keypair.clone()
        }
        fn peer_id(&self) -> Result<String, String> {
            self.calls.push("id");
            self.id.clone()
        }
        fn uuid(&self) -> Vec<u8> {
            self.calls.push("uuid");
            vec![9, 9]
        }
        fn strip_env(&self) {
            self.calls.push("strip");
        }
    }

    fn ok_platform<'a>(calls: &'a Calls, reply: &[u8]) -> MockPlatform<'a> {
        MockPlatform {
            calls,
            claim: Ok(()),
            reply: Ok(reply.to_vec()),
            auth: Ok(()),
            seen_message: RefCell::new(None),
        }
    }
    fn ok_inst(calls: &Calls) -> MockInst<'_> {
        MockInst {
            calls,
            bootstrap: Ok(()),
            keypair: Ok(vec![1, 2, 3]),
            id: Ok("424242".to_owned()),
        }
    }

    // LC-R1: happy path order (A4) and content.
    #[test]
    fn root_sequence_order_and_handoff() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"ACK\"}");
        let i = ok_inst(&calls);
        let own = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap();
        assert_eq!(own, "owned");
        assert_eq!(
            calls.list(),
            vec![
                "claim",
                "bootstrap",
                "keypair",
                "uuid",
                "id",
                "gate",
                "preconnect",
                "wait-auth",
                "gate-closed",
                "strip"
            ]
        );
        let msg = p.seen_message.borrow().clone().unwrap();
        assert!(!msg.contains('\n'));
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["id"], "424242");
        assert_eq!(v["pk"], "AQID");
        assert_eq!(v["uuid"], "CQk=");
        assert_eq!(v["auth_ok_handle"], "000000000000012C");
        assert_eq!(v["auth_fail_handle"], "0000000000000130");
    }

    // LC-R8 (D5 v3): the technical ACK alone never ends the sequence; the
    // gate decides. AuthFAIL / Stop / timeout -> PreConnect stage, exit 6,
    // no strip, gate closed.
    #[test]
    fn gate_outcomes_are_terminal_without_strip() {
        for auth in [
            Err(LifecycleError::Denied("authorization denied".to_owned())),
            Err(LifecycleError::Denied("stop".to_owned())),
            Err(LifecycleError::Timeout("authorization".to_owned())),
            Err(LifecycleError::Object("wait failed".to_owned())),
        ] {
            let calls = Calls::default();
            let mut p = ok_platform(&calls, b"{\"v\":1,\"op\":\"ACK\"}");
            p.auth = auth.clone();
            let i = ok_inst(&calls);
            let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
            assert_eq!(e.stage, Stage::PreConnect);
            assert_eq!(e.stage.exit_code(), 6);
            assert!(e.reason.contains(&auth.unwrap_err().to_string()), "{}", e.reason);
            let l = calls.list();
            assert!(l.contains(&"wait-auth"));
            assert!(l.contains(&"gate-closed"));
            assert!(!l.contains(&"strip"));
        }
    }

    // LC-R9 (D5 v3): technical NACK -> no gate wait at all, gate closed.
    #[test]
    fn technical_nack_skips_the_gate_wait() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"NACK\",\"desc\":\"handle takeover failed\"}");
        let i = ok_inst(&calls);
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        assert_eq!(e.stage, Stage::PreConnect);
        let l = calls.list();
        assert!(!l.contains(&"wait-auth"));
        assert!(l.contains(&"gate-closed"));
        assert!(!l.contains(&"strip"));
    }

    // LC-R2: BUSY -> nothing else happens, exit code 4.
    #[test]
    fn busy_touches_nothing() {
        let calls = Calls::default();
        let mut p = ok_platform(&calls, b"{\"v\":1,\"op\":\"ACK\"}");
        p.claim = Err(LifecycleError::Busy("instance exists".to_owned()));
        let i = ok_inst(&calls);
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        assert_eq!(e.stage, Stage::Ownership);
        assert_eq!(e.stage.exit_code(), 4);
        assert_eq!(calls.list(), vec!["claim"]);
    }

    // LC-R3: bootstrap failure -> no key pair, no PRE_CONNECT, no strip.
    #[test]
    fn bootstrap_failure_stops_before_keypair() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"ACK\"}");
        let mut i = ok_inst(&calls);
        i.bootstrap = Err("store failed".to_owned());
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        assert_eq!(e.stage, Stage::Bootstrap);
        assert_eq!(e.stage.exit_code(), 3);
        assert_eq!(calls.list(), vec!["claim", "bootstrap"]);
    }

    // LC-R4: key pair not durable -> no PRE_CONNECT.
    #[test]
    fn keypair_failure_stops_before_preconnect() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"ACK\"}");
        let mut i = ok_inst(&calls);
        i.keypair = Err("not persisted".to_owned());
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        assert_eq!(e.stage, Stage::KeyPair);
        assert_eq!(calls.list(), vec!["claim", "bootstrap", "keypair"]);
    }

    // LC-R5: NACK is terminal, env is NOT stripped, exit code 6.
    #[test]
    fn nack_is_terminal_without_strip() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"NACK\",\"desc\":\"no\"}");
        let i = ok_inst(&calls);
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        assert_eq!(e.stage, Stage::PreConnect);
        assert_eq!(e.stage.exit_code(), 6);
        assert!(e.reason.contains("nack: no"), "{}", e.reason);
        assert!(!calls.list().contains(&"strip"));
    }

    // LC-R6: timeout / pipe failure / garbage reply are terminal.
    #[test]
    fn transport_failures_are_terminal() {
        for reply in [
            Err(LifecycleError::Timeout("reply".to_owned())),
            Err(LifecycleError::Pipe("not found".to_owned())),
            Ok(b"{\"v\":1,\"op\":\"STATUS\"}".to_vec()),
            Ok(b"garbage".to_vec()),
        ] {
            let calls = Calls::default();
            let mut p = ok_platform(&calls, b"");
            p.reply = reply;
            let i = ok_inst(&calls);
            let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
            assert_eq!(e.stage, Stage::PreConnect);
            assert!(!calls.list().contains(&"strip"));
        }
    }

    // LC-R7: the reason strings never carry key material.
    #[test]
    fn failure_text_has_no_secrets() {
        let calls = Calls::default();
        let p = ok_platform(&calls, b"{\"v\":1,\"op\":\"NACK\"}");
        let i = ok_inst(&calls);
        let e = run_root_sequence("K", &p, &i, &Timeouts::default()).unwrap_err();
        let text = e.to_string();
        assert!(!text.contains("AQID"));
        assert!(!text.contains("424242"));
    }
}
