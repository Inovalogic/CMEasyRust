// CMEasyRust: hard CM network/security policy for a CM-managed request.
//
// Purpose:
// A CM-managed host must only reach its rendezvous/relay through the
// CM-authorised path. The policy below is not a server option, not a
// technician option and not a local option: it is applied last, on top of
// the server request profile, so that no JSON value can weaken it.
//
// Each entry names the stock option that carries the invariant and the
// code path that consumes it (RustDesk 1.4.9, frozen baseline). Entries
// that a stock option cannot guarantee on every path are listed separately
// in `NOT_OPTION_BACKED` and are handled by dedicated code gates.
//
// Upgrade note:
// Re-audit every consumer line below when rebasing; option semantics are
// decided by `config::option2bool()` (`enable-*` -> value != "N",
// `allow-*` / `direct-server` -> value == "Y").

use super::managed_config::Layer;

/// One hard-policy entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardRule {
    pub layer: Layer,
    pub key: &'static str,
    pub value: &'static str,
}

/// Hard CM policy (ordered; written last into the persisted option map of `layer`).
///
/// Source audit (frozen 1.4.9):
/// - `allow-websocket=Y`: `config::use_ws()` (config.rs:2843) ->
///   `RendezvousMediator::start` takes the TCP path (rendezvous_mediator.rs:486),
///   `handle_intranet`/`handle_punch_hole` force `relay = true`
///   (rendezvous_mediator.rs:580, :659). This single key gives WSS-only +
///   forced relay for every rendezvous-initiated connection.
/// - `disable-udp=Y`: `is_udp_disabled()` (common.rs:2316) -> TCP path as
///   well (rendezvous_mediator.rs:487). Belt to the braces above.
/// - `direct-server=N`: `direct_server()` listener stays closed
///   (rendezvous_mediator.rs:850-853). No direct TCP access port.
/// - `enable-lan-discovery=N`: LAN discovery responder off (lan.rs:40).
/// - `allow-insecure-tls-fallback=N`: `allow_insecure_tls_fallback()`
///   (config.rs:2849) must not downgrade the WSS transport.
/// - `enable-udp-punch=N`, `enable-ipv6-punch=N`: these are LOCAL settings,
///   read through `get_local_option()` (common.rs:1092-1115) ->
///   `LocalConfig::get_option` (config.rs:2203-2210); they belong to
///   `OVERWRITE_LOCAL_SETTINGS`, not to `OVERWRITE_SETTINGS`.
/// - `approve-mode=password` (D5 v3.5, Rust batch 2, owner 2026-10-20): the
///   request password is the only technician authorization. Consumers:
///   `password_security::approve_mode()` (hbb_common password_security.rs:77)
///   -> login (connection.rs:2685-2724: no password = CM entry without the
///   Accept button, wrong password = LOGIN_MSG_PASSWORD_WRONG); both CM UIs
///   hide Accept (flutter server_page.dart:1062, sciter cm.tis:44). The IPC
///   `Data::Authorize` receiver is not option-backed: see `hooks::authorize_ignored`.
///   Pairs with `verification-method=use-permanent-password` below (the
///   bootstrap sets the request password as the permanent password).
pub const HARD_POLICY: &[HardRule] = &[
    HardRule {
        layer: Layer::Settings,
        key: "allow-websocket",
        value: "Y",
    },
    HardRule {
        layer: Layer::Settings,
        key: "disable-udp",
        value: "Y",
    },
    HardRule {
        layer: Layer::Settings,
        key: "direct-server",
        value: "N",
    },
    HardRule {
        layer: Layer::Settings,
        key: "enable-lan-discovery",
        value: "N",
    },
    HardRule {
        layer: Layer::Settings,
        key: "allow-insecure-tls-fallback",
        value: "N",
    },
    HardRule {
        layer: Layer::Settings,
        key: "verification-method",
        value: "use-permanent-password",
    },
    HardRule {
        layer: Layer::Settings,
        key: "approve-mode",
        value: "password",
    },
    HardRule {
        layer: Layer::Local,
        key: "enable-udp-punch",
        value: "N",
    },
    HardRule {
        layer: Layer::Local,
        key: "enable-ipv6-punch",
        value: "N",
    },
];

/// Invariants that no stock option carries on every code path; each is a
/// separate code gate (documented here so the policy list is complete).
///
/// - RequestRelay trust boundary (initiator-supplied `relay_server` /
///   `secure=false`): client-side hardening in `rendezvous_mediator.rs`
///   `handle_request_relay`, KEEP pending server-side proof (decision P7).
/// - Portable-service elevation on a SYSTEM host: `elevation_allowed()`
///   gate (RD-ELEV-GATE).
pub const NOT_OPTION_BACKED: &[&str] =
    &["request-relay-trust-boundary", "elevation-gate-system-host"];

/// True if `key` in `layer` is protected by the hard policy.
pub fn is_hard_key(layer: Layer, key: &str) -> bool {
    HARD_POLICY.iter().any(|r| r.layer == layer && r.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_per_layer() {
        for (i, a) in HARD_POLICY.iter().enumerate() {
            for b in &HARD_POLICY[i + 1..] {
                assert!(!(a.layer == b.layer && a.key == b.key), "duplicate {:?}", a);
            }
        }
    }

    #[test]
    fn punch_keys_are_local_layer() {
        // get_local_option() reads LocalConfig -> OVERWRITE_LOCAL_SETTINGS.
        assert!(is_hard_key(Layer::Local, "enable-udp-punch"));
        assert!(is_hard_key(Layer::Local, "enable-ipv6-punch"));
        assert!(!is_hard_key(Layer::Settings, "enable-udp-punch"));
    }

    #[test]
    fn transport_keys_are_settings_layer() {
        for k in ["allow-websocket", "disable-udp", "direct-server"] {
            assert!(is_hard_key(Layer::Settings, k), "{}", k);
        }
        assert!(!is_hard_key(Layer::Display, "allow-websocket"));
    }

    // Rust batch 2: password-only authorization is a pair of settings-layer rules
    #[test]
    fn password_only_authorization_keys() {
        assert!(is_hard_key(Layer::Settings, "approve-mode"));
        assert!(is_hard_key(Layer::Settings, "verification-method"));
        let v = |k: &str| {
            HARD_POLICY
                .iter()
                .find(|r| r.layer == Layer::Settings && r.key == k)
                .map(|r| r.value)
        };
        assert_eq!(v("approve-mode"), Some("password"));
        assert_eq!(v("verification-method"), Some("use-permanent-password"));
    }
}
