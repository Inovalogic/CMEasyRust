// CMEasyRust: transport policy of the technician's UI client (D5 v3.5, Rust batch 2).
//
// "A link is a guarantee" (owner 2026-10-20): a `rustdesk://<id>/r@<host>?key=…&password=…` or
// `cmeasyrust://…` link (`LINK_SCHEMES`) must connect the same way whatever the settings dialog
// holds. The link carries the ID server, the key and the password (stock `id@host?key=` form,
// per connection); the transport is a process-wide setting, so it is pinned here, in memory,
// for every CMEasyRust process that acts as a UI client: the stock OVERWRITE_* maps win over
// the persisted user options (`Config::get_option`, `LocalConfig::get_option`, hbb_common
// config.rs `get_or`) and are never written to the profile. CM runtime roles get their managed
// config from the bootstrap (HARD_POLICY) and are not touched here.
//
// Source audit (frozen 1.4.9, hbb_common 7e1c392c):
// - `allow-websocket=Y`: `config::use_ws()` -> `check_ws()` (hbb_common websocket.rs:340-398)
//   turns `host:21116` / `host:21117` into `ws(s)://host/ws/id` / `/ws/relay` on the
//   rendezvous leg (client.rs:307) and the relay leg (client.rs:903-915). BetterDesk pairs
//   relay sessions per transport (#290 `relayTransportMismatch`): a WS host needs a WS client.
// - `api-server`: `check_ws()` picks `wss` only when the raw value `starts_with("https")`
//   (websocket.rs:391-392), otherwise plain `ws`. Always pinned (review C1): a usable https
//   value is kept in the form `check_ws()` reads (trimmed, lowercase scheme), anything else is
//   replaced by a non-resolving RFC 2606 `.invalid` name, so no API traffic goes anywhere by
//   accident and a later change of a lower config layer cannot downgrade the transport.
// - `disable-udp=Y`, `enable-udp-punch=N`, `enable-ipv6-punch=N`: no punch attempts before the
//   relay (the links use `/r` = force relay anyway).
// - `allow-insecure-tls-fallback=N`: the WSS transport must not downgrade.
//
// Scope (review C3): the stock core_main branches that end in a UI client, see
// `is_ui_client_args`. Services, CM roles, the CM window, tray and CLI maintenance commands
// are not touched. The core_main hook runs before both the Flutter early return
// (`core_main_invoke_new_connection`) and the stock `--noinstall` handling.

use super::managed_config::Layer;
use super::policy::HardRule;
use hbb_common::log;

/// Pinned client transport (ordered; written into the stock OVERWRITE_* map of `layer`).
pub const CLIENT_POLICY: &[HardRule] = &[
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
        key: "allow-insecure-tls-fallback",
        value: "N",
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

/// `api-server` pinned when the effective value is not a usable https URL: only the scheme
/// matters for `check_ws()`; `.invalid` never resolves (RFC 2606).
pub const API_SERVER_FALLBACK: &str = "https://cmeasyrust.invalid";

/// The scheme `check_ws()` tests, in the form every pinned `api-server` value starts with.
const HTTPS: &str = "https://";

/// Stock flag that turns any command line into the main window: core_main.rs:140-142
/// `args.clear()`, before the role dispatch. Started by "run without install" on the install
/// page (ui_interface.rs:122-123) and by the setup relaunch (`elevate_or_run_as_system`).
const NOINSTALL: &str = "--noinstall";

/// Stock connect commands a UI client process is started with (core_main.rs / ui.rs).
const CONNECT_COMMANDS: &[&str] = &[
    "--connect",
    "--play",
    "--file-transfer",
    "--view-camera",
    "--port-forward",
    "--terminal",
    "--rdp",
];

/// Link schemes the technician's client takes, whatever the app name of this installation
/// (owner 2026-10-23, Rust batch 2.2): the CM Server generates one of them and the OS starts
/// the exe registered for the scheme - stock RustDesk, CMEasyRust Sciter or CMEasyRust Flutter.
/// CMEasyRust thus stands in for the stock client without its install or its config; one
/// registration serves the links of every installation (no per-app-name scheme).
pub const LINK_SCHEMES: &[&str] = &["rustdesk://", "cmeasyrust://"];

/// Length of the `LINK_SCHEMES` entry `arg` starts with (ASCII case-insensitive), `None` when
/// `arg` is not such a link. Checked slice (review C2): an argument shorter than the scheme, or
/// with a multi-byte character across the scheme length, is simply not a link.
pub fn link_scheme_len(arg: &str) -> Option<usize> {
    LINK_SCHEMES
        .iter()
        .find(|p| {
            arg.get(..p.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(p))
        })
        .map(|p| p.len())
}

/// `api-server` value pinned for a UI client (always pinned, review C1). A usable https value
/// (non-empty authority, no whitespace or control character) is kept in the form `check_ws()`
/// reads verbatim: surrounding whitespace removed, lowercase `https://` scheme, the rest
/// unchanged. Anything else gives `API_SERVER_FALLBACK`.
pub fn api_server_policy_value(current: &str) -> String {
    let v = current.trim();
    // checked slice: a non-ASCII value must not panic at the scheme boundary
    if let Some(scheme) = v.get(..HTTPS.len()) {
        if scheme.eq_ignore_ascii_case(HTTPS) {
            let rest = &v[HTTPS.len()..];
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            if !authority.is_empty() && !rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return format!("{}{}", HTTPS, rest);
            }
        }
    }
    API_SERVER_FALLBACK.to_owned()
}

/// True for a process that acts as a UI client (review C3). Mirrors the stock core_main
/// branches that end in a UI before the role dispatch; `args` = the arguments after the
/// executable with the stock flags `--elevate`, `--run-as-system`, `--quick_support` and
/// `--no-server` already removed (core_main.rs:70-80):
/// - no argument: main window;
/// - Flutter, a connect command anywhere: `_is_flutter_invoke_new_connection` (core_main.rs:56-69)
///   returns early through `core_main_invoke_new_connection` (core_main.rs:131-134);
/// - `--noinstall` anywhere: `args.clear()` -> main window (core_main.rs:140-142);
/// - a `LINK_SCHEMES` link first (also the empty one);
/// - a connect command first (the Sciter UI reads `args[0]`).
///
/// A non-installed `--elevate` / `--run-as-system` helper (alone or with `--noinstall`) also
/// counts: it ends in `elevate_or_run_as_system` (core_main.rs:195-198) before any UI or network
/// code, and the portable service reads no option - the in-memory pins have no effect there.
pub fn is_ui_client_args(args: &[String], flutter: bool) -> bool {
    let Some(first) = args.first() else {
        return true;
    };
    if flutter && args.iter().any(|a| CONNECT_COMMANDS.contains(&a.as_str())) {
        return true;
    }
    if args.iter().any(|a| a == NOINSTALL) {
        return true;
    }
    link_scheme_len(first).is_some() || CONNECT_COMMANDS.contains(&first.as_str())
}

/// Applies the client policy to this process when `args` describe a UI client.
/// `args` = the arguments after the executable (core_main.rs `args`).
pub fn apply_if_ui_client(args: &[String]) {
    if !is_ui_client_args(args, cfg!(feature = "flutter")) {
        return;
    }
    let kept = pin_client_policy(&hbb_common::config::Config::get_option("api-server"));
    log::info!(
        "CMEasyRust: client transport policy pinned: {} option(s) + api-server ({})",
        CLIENT_POLICY.len(),
        if kept {
            "configured https"
        } else {
            API_SERVER_FALLBACK
        }
    );
}

/// Writes the client policy and the `api-server` value derived from `current_api` (the
/// effective value) into the stock in-memory OVERWRITE_* maps; the stored profile is not
/// written. True when the configured https value was kept.
fn pin_client_policy(current_api: &str) -> bool {
    use hbb_common::config::{OVERWRITE_LOCAL_SETTINGS, OVERWRITE_SETTINGS};
    for r in CLIENT_POLICY {
        let map = match r.layer {
            Layer::Settings => &*OVERWRITE_SETTINGS,
            Layer::Local => &*OVERWRITE_LOCAL_SETTINGS,
            Layer::Display => continue, // no display rule in the client policy
        };
        map.write()
            .unwrap()
            .insert(r.key.to_owned(), r.value.to_owned());
    }
    let api = api_server_policy_value(current_api);
    let kept = api != API_SERVER_FALLBACK;
    OVERWRITE_SETTINGS
        .write()
        .unwrap()
        .insert("api-server".to_owned(), api);
    kept
}

// --- Sciter: `rustdesk://` / `cmeasyrust://` link -> command line ----------------------------
//
// The Sciter UI takes only `--connect <id> [password]` (ui.rs:126-163) and has no URI
// handling at all; the Flutter UI parses links in Dart (`urlLinkToCmdArgs`, any scheme). This
// converts the forms the CM Server generates (and the stock ones) into the Sciter command line
// so both UIs accept the same link (<scheme> = a `LINK_SCHEMES` entry):
//   <scheme><id>[/r[@<host>]]?key=K&password=P      -> --connect "<id>/r@<host>?key=K" P
//   <scheme>connect/<id>?…, <scheme>play/<id>?…     -> --connect
//   <scheme>connection/new/<id>?…                   -> --connect (stock compatibility form)
//   <scheme>file-transfer/<id>?…, port-forward, rdp -> the matching Sciter command
// `relay` (stock force-relay flag) is folded into the `/r` id form; other commands are
// refused (None) and the caller keeps the stock behaviour.

/// Percent-decoding of one query value (`%2B` -> `+`, `+` is left as is: the key is base64
/// and the generator percent-encodes it).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = hex {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits `k=v&k2=v2` into decoded pairs with lower-case keys.
fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.find('=') {
            Some(i) => (
                p[..i].to_ascii_lowercase(),
                percent_decode(&p[i + 1..]),
            ),
            None => (p.to_ascii_lowercase(), String::new()),
        })
        .collect()
}

/// `LINK_SCHEMES` link -> Sciter arguments `[command, id, password]`; `None` when the
/// argument is not such a link or not a connect link for this UI (empty link, unknown command,
/// no id). Called with every first Sciter argument, which need not be a link at all.
pub fn sciter_args_from_uri(uri: &str) -> Option<Vec<String>> {
    // review C2: checked slice inside link_scheme_len, the scheme length is a char boundary
    let rest = &uri[link_scheme_len(uri)?..];
    let (main, query) = match rest.find('?') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    let main = main.trim_end_matches('/');
    if main.is_empty() {
        return None;
    }
    let (authority, path) = match main.find('/') {
        Some(i) => (&main[..i], &main[i..]),
        None => (main, ""),
    };
    let (command, id) = match authority.to_ascii_lowercase().as_str() {
        "connect" | "play" => ("--connect", path.trim_start_matches('/').to_owned()),
        "file-transfer" => ("--file-transfer", path.trim_start_matches('/').to_owned()),
        "port-forward" => ("--port-forward", path.trim_start_matches('/').to_owned()),
        "rdp" => ("--rdp", path.trim_start_matches('/').to_owned()),
        "connection" => ("--connect", path.strip_prefix("/new/")?.to_owned()),
        "view-camera" | "terminal" | "terminal-admin" | "config" | "password" => return None,
        _ => {
            // <id>, <id>/r, <id>/r@<host> (stock Flutter accepts exactly these path forms)
            if !(path.is_empty() || path == "/r" || path.starts_with("/r@")) {
                return None;
            }
            ("--connect", format!("{}{}", authority, path))
        }
    };
    if id.is_empty() || id.contains(char::is_whitespace) {
        return None;
    }
    // <raw>[/r][@<server>] : the stock `--relay` flag has no Sciter equivalent, the `/r`
    // suffix of the raw id carries it (client.rs handle_relay_id)
    let (raw, server) = match id.find('@') {
        Some(i) => (id[..i].to_owned(), id[i..].to_owned()),
        None => (id, String::new()),
    };
    let mut raw = raw;
    let mut password = String::new();
    let mut key = String::new();
    for (k, v) in query_pairs(query) {
        match k.as_str() {
            "key" => key = v,
            "password" => password = v,
            "relay" if !raw.ends_with("/r") => raw.push_str("/r"),
            _ => {}
        }
    }
    let mut id = format!("{}{}", raw, server);
    if !key.is_empty() {
        id = format!("{}?key={}", id, key);
    }
    Some(vec![command.to_owned(), id, password])
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::config::{
        Config, LocalConfig, DEFAULT_SETTINGS, OVERWRITE_LOCAL_SETTINGS, OVERWRITE_SETTINGS,
    };

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // The OVERWRITE_* / DEFAULT_* maps are process-wide: the tests that touch them run one at
    // a time and start and end with this module's keys removed. Only in-memory maps are used,
    // the stored profile is never written.
    static CONFIG_MAPS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Maps {
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for Maps {
        fn drop(&mut self) {
            clear_maps();
        }
    }

    fn maps() -> Maps {
        let guard = CONFIG_MAPS.lock().unwrap_or_else(|e| e.into_inner());
        clear_maps();
        Maps { _guard: guard }
    }

    fn clear_maps() {
        {
            let mut settings = OVERWRITE_SETTINGS.write().unwrap();
            for r in CLIENT_POLICY {
                settings.remove(r.key);
            }
            settings.remove("api-server");
        }
        {
            let mut local = OVERWRITE_LOCAL_SETTINGS.write().unwrap();
            for r in CLIENT_POLICY {
                local.remove(r.key);
            }
        }
        DEFAULT_SETTINGS.write().unwrap().remove("api-server");
    }

    fn pinned_api() -> Option<String> {
        OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .get("api-server")
            .cloned()
    }

    #[test]
    fn cp1_client_policy_keys_unique_and_in_the_right_layer() {
        for (i, a) in CLIENT_POLICY.iter().enumerate() {
            for b in &CLIENT_POLICY[i + 1..] {
                assert!(!(a.layer == b.layer && a.key == b.key), "duplicate {:?}", a);
            }
        }
        let layer = |k: &str| CLIENT_POLICY.iter().find(|r| r.key == k).map(|r| r.layer);
        assert_eq!(layer("allow-websocket"), Some(Layer::Settings));
        assert_eq!(layer("enable-udp-punch"), Some(Layer::Local));
        assert_eq!(layer("enable-ipv6-punch"), Some(Layer::Local));
        // every client rule that also exists in the host HARD_POLICY carries the same value
        for c in CLIENT_POLICY {
            if let Some(h) = super::super::policy::HARD_POLICY
                .iter()
                .find(|h| h.layer == c.layer && h.key == c.key)
            {
                assert_eq!(h.value, c.value, "{}", c.key);
            }
        }
    }

    #[test]
    fn cp2_api_server_value_normalized_or_fallback() {
        // review C1: not usable -> fallback (also non-ASCII around the scheme, no panic)
        for v in [
            "",
            "   ",
            "http://x.example",
            "x.example:21114",
            "ftp://x.example",
            "httpsx.example",
            "https://",
            "https:///path",
            "https://?q=1",
            "https://a b.example",
            "https://x.example/\u{0}",
            "httpsé",
            "https:/é",
            "https:/€",
        ] {
            assert_eq!(api_server_policy_value(v), API_SERVER_FALLBACK, "{:?}", v);
        }
        // usable https -> kept in the form check_ws reads: trimmed, lowercase scheme, rest as is
        assert_eq!(
            api_server_policy_value("https://x.example"),
            "https://x.example"
        );
        assert_eq!(
            api_server_policy_value(" HTTPS://x.example/"),
            "https://x.example/"
        );
        assert_eq!(
            api_server_policy_value("\tHtTpS://X.Example:443/api \n"),
            "https://X.Example:443/api"
        );
        assert_eq!(
            api_server_policy_value("https://bd.example:21114"),
            "https://bd.example:21114"
        );
        assert!(API_SERVER_FALLBACK.ends_with(".invalid"));
        // every pinned value passes check_ws' raw test (websocket.rs:392 starts_with("https"))
        for v in [
            "",
            " HTTPS://x.example/",
            "http://x",
            "https://x",
            "https:/é",
        ] {
            assert!(api_server_policy_value(v).starts_with(HTTPS), "{:?}", v);
        }
    }

    #[test]
    fn cp3_ui_client_detection_mirrors_stock_core_main() {
        let ui: &[&[&str]] = &[
            &[],
            &["--noinstall"],
            &["--install", "--noinstall"], // stock clears the args -> main window
            &["--connect", "123", "--noinstall"],
            &["cmeasyrust://"],
            &["CMEasyRust://123/r@h?key=k"],
            &["rustdesk://"],
            &["RustDesk://123/r@h?key=k"],
            &["--connect", "123"],
            &["--file-transfer", "123"],
            &["--rdp", "123"],
        ];
        let not_ui = [
            "--cm-service",
            "--server",
            "--cm-server",
            "--cm",
            "--cm-no-ui",
            "--service",
            "--tray",
            "--install",
            "--silent-install",
            "--uninstall",
            "--update",
            "--option",
            "--config",
            "--import-config",
            "--password",
            "--get-id",
        ];
        for flutter in [false, true] {
            for a in ui {
                assert!(
                    is_ui_client_args(&s(a), flutter),
                    "{:?} flutter={}",
                    a,
                    flutter
                );
            }
            for a in not_ui {
                assert!(
                    !is_ui_client_args(&s(&[a, "x"]), flutter),
                    "{} flutter={}",
                    a,
                    flutter
                );
            }
            assert!(!is_ui_client_args(&s(&["--server", "--cm-child"]), flutter));
            assert!(!is_ui_client_args(&s(&["cmeasyrust_x://123"]), flutter)); // app-name scheme
            assert!(!is_ui_client_args(&s(&["aaaaaaaaaaaaéé"]), flutter)); // non-ASCII, no panic
        }
        // a connect command after another argument: Flutter returns early through
        // core_main_invoke_new_connection (UI client), Sciter dispatches args[0] (--password)
        let late = s(&["--password", "pw", "--connect", "123"]);
        assert!(is_ui_client_args(&late, true));
        assert!(!is_ui_client_args(&late, false));
    }

    #[test]
    fn cp4_apply_pins_overwrite_maps_in_memory() {
        let _m = maps();
        // not a UI client -> nothing pinned
        apply_if_ui_client(&s(&["--cm-service"]));
        apply_if_ui_client(&s(&["--server", "--cm-child"]));
        assert_eq!(pinned_api(), None);
        assert!(!OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .contains_key("allow-websocket"));
        assert!(!OVERWRITE_LOCAL_SETTINGS
            .read()
            .unwrap()
            .contains_key("enable-udp-punch"));
        // UI client -> every rule + api-server pinned in memory
        apply_if_ui_client(&s(&["--connect", "123/r@h?key=k"]));
        assert_eq!(Config::get_option("allow-websocket"), "Y");
        assert_eq!(Config::get_option("disable-udp"), "Y");
        assert_eq!(Config::get_option("allow-insecure-tls-fallback"), "N");
        assert_eq!(LocalConfig::get_option("enable-udp-punch"), "N");
        assert_eq!(LocalConfig::get_option("enable-ipv6-punch"), "N");
        assert!(Config::get_option("api-server").starts_with(HTTPS));
        assert!(pinned_api().is_some());
        // review C3: a --noinstall start is pinned as well
        clear_maps();
        apply_if_ui_client(&s(&["--noinstall"]));
        assert_eq!(Config::get_option("allow-websocket"), "Y");
        assert!(pinned_api().is_some());
        // b2.2: a stock-scheme link start is pinned as well
        clear_maps();
        apply_if_ui_client(&s(&["rustdesk://123/r@h?key=k&password=p"]));
        assert_eq!(Config::get_option("allow-websocket"), "Y");
        assert_eq!(LocalConfig::get_option("enable-udp-punch"), "N");
        assert!(pinned_api().is_some());
    }

    #[test]
    fn cp5_percent_decode() {
        assert_eq!(percent_decode("abc"), "abc");
        assert_eq!(percent_decode("a%2Bb%2Fc%3D"), "a+b/c=");
        assert_eq!(percent_decode("%zz%2"), "%zz%2"); // malformed stays literal
        assert_eq!(percent_decode("x%"), "x%");
    }

    #[test]
    fn cp6_sciter_link_forms() {
        // the CM Server form (generator): id/r@host + key + password
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://123456789/r@bd.example?key=Uv%2BqyD%3D&password=p1"),
            Some(s(&["--connect", "123456789/r@bd.example?key=Uv+qyD=", "p1"]))
        );
        // scheme case-insensitive, no query
        assert_eq!(
            sciter_args_from_uri("CMEasyRust://123456789"),
            Some(s(&["--connect", "123456789", ""]))
        );
        // stock forms
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://connect/123?password=x"),
            Some(s(&["--connect", "123", "x"]))
        );
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://connection/new/123?key=k"),
            Some(s(&["--connect", "123?key=k", ""]))
        );
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://file-transfer/123@h?key=k&password=p"),
            Some(s(&["--file-transfer", "123@h?key=k", "p"]))
        );
        // stock `relay` flag -> /r id form
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://connect/123@h?key=k&relay=true"),
            Some(s(&["--connect", "123/r@h?key=k", ""]))
        );
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://123?relay"),
            Some(s(&["--connect", "123/r", ""]))
        );
        // refused: empty, unsupported command, odd path, other scheme
        assert_eq!(sciter_args_from_uri("cmeasyrust://"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust:////"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust://config/abc"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust://terminal/123"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust://123/x@h"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust://connect/"), None);
        assert_eq!(sciter_args_from_uri("cmeasyrust_x://123"), None);
        // b2.2: the stock scheme takes the same forms
        assert_eq!(
            sciter_args_from_uri("rustdesk://123456789/r@bd.example?key=Uv%2BqyD%3D&password=p1"),
            Some(s(&[
                "--connect",
                "123456789/r@bd.example?key=Uv+qyD=",
                "p1"
            ]))
        );
        assert_eq!(
            sciter_args_from_uri("rustdesk://connection/new/123?key=k&password=p"),
            Some(s(&["--connect", "123?key=k", "p"]))
        );
        assert_eq!(
            sciter_args_from_uri("RUSTDESK://file-transfer/123@h?key=k&relay=1"),
            Some(s(&["--file-transfer", "123/r@h?key=k", ""]))
        );
        assert_eq!(sciter_args_from_uri("rustdesk://"), None);
        assert_eq!(sciter_args_from_uri("rustdesk://config/abc"), None);
    }

    #[test]
    fn cp7_api_server_pinned_also_when_already_https() {
        let _m = maps();
        // review C1: stored https value, override map without api-server -> pinned
        assert_eq!(pinned_api(), None);
        assert!(pin_client_policy("https://api.example"));
        assert_eq!(pinned_api().as_deref(), Some("https://api.example"));
        assert_eq!(Config::get_option("api-server"), "https://api.example");
        // a later change of a lower layer to http / empty leaves the effective value pinned
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("api-server".to_owned(), "http://api.example".to_owned());
        assert_eq!(Config::get_option("api-server"), "https://api.example");
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("api-server".to_owned(), String::new());
        assert_eq!(Config::get_option("api-server"), "https://api.example");
        // pinning again in the same process (the pinned value read back): same value, idempotent
        assert!(pin_client_policy(&Config::get_option("api-server")));
        assert_eq!(pinned_api().as_deref(), Some("https://api.example"));
        // non-canonical https -> normalized pinned value
        clear_maps();
        assert!(pin_client_policy(" HTTPS://x.example/"));
        assert_eq!(Config::get_option("api-server"), "https://x.example/");
        // not usable / empty -> fallback pinned
        clear_maps();
        assert!(!pin_client_policy("http://x.example"));
        assert_eq!(Config::get_option("api-server"), API_SERVER_FALLBACK);
        clear_maps();
        assert!(!pin_client_policy(""));
        assert_eq!(Config::get_option("api-server"), API_SERVER_FALLBACK);
    }

    #[test]
    fn cp8_sciter_link_detection_is_utf8_safe() {
        // review C2 case: 12 ASCII bytes, then 2-byte characters - byte 13 lies inside 'é'
        assert_eq!(sciter_args_from_uri("aaaaaaaaaaaaéé"), None);
        // multi-byte characters across every position around the scheme lengths
        let longest = LINK_SCHEMES.iter().map(|p| p.len()).max().unwrap();
        for k in 0..=longest + 2 {
            for tail in ["é", "€", "😀", "ééé"] {
                let arg = format!("{}{}", "a".repeat(k), tail);
                assert_eq!(sciter_args_from_uri(&arg), None, "{:?}", arg);
                assert!(
                    !is_ui_client_args(std::slice::from_ref(&arg), false),
                    "{:?}",
                    arg
                );
            }
        }
        // a scheme cut by a multi-byte character, short input, another ASCII prefix: None
        for a in [
            "rustdesk:/é",
            "rustdesk:€",
            "cmeasyrust:/é",
            "cmeasyrust😀",
            "rustdesk:/😀/1",
        ] {
            assert_eq!(link_scheme_len(a), None, "{:?}", a);
            assert_eq!(sciter_args_from_uri(a), None, "{:?}", a);
        }
        assert_eq!(sciter_args_from_uri("cmr"), None);
        assert_eq!(sciter_args_from_uri("xmrustdesk://123"), None);
        // CM links keep working, non-ASCII after the scheme is carried, not a crash
        assert_eq!(
            sciter_args_from_uri("CMEASYRUST://123"),
            Some(s(&["--connect", "123", ""]))
        );
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://123?password=%C3%A9"),
            Some(s(&["--connect", "123", "é"]))
        );
        assert_eq!(
            sciter_args_from_uri("cmeasyrust://123?password=é"),
            Some(s(&["--connect", "123", "é"]))
        );
        assert_eq!(
            sciter_args_from_uri("rustdesk://123?password=é"),
            Some(s(&["--connect", "123", "é"]))
        );
    }

    #[test]
    fn cp9_both_link_schemes_whatever_the_app_name() {
        // owner 2026-10-23: the CM Server generates rustdesk:// or cmeasyrust:// links, the OS
        // starts the exe registered for the scheme; CMEasyRust takes both and no other scheme
        for scheme in [
            "rustdesk://",
            "cmeasyrust://",
            "RustDesk://",
            "CMEASYRUST://",
        ] {
            let link = format!(
                "{}123456789/r@bd.example?key=Uv%2BqyD%3D&password=p1",
                scheme
            );
            assert_eq!(link_scheme_len(&link), Some(scheme.len()), "{}", link);
            assert_eq!(
                sciter_args_from_uri(&link),
                Some(s(&[
                    "--connect",
                    "123456789/r@bd.example?key=Uv+qyD=",
                    "p1"
                ])),
                "{}",
                link
            );
            for flutter in [false, true] {
                assert!(
                    is_ui_client_args(std::slice::from_ref(&link), flutter),
                    "{} flutter={}",
                    link,
                    flutter
                );
            }
        }
        // the per-installation app-name scheme and look-alikes are not links
        for a in [
            "cmeasyrust_x://123",
            "cmeasyrust-x://123",
            "xrustdesk://123",
            "rustdesk:123",
            "rustdesk:/123",
            "rustdesk//123",
            "cmeasyrust:123",
            "https://123",
            "rustdesk",
            "",
        ] {
            assert_eq!(link_scheme_len(a), None, "{:?}", a);
            assert_eq!(sciter_args_from_uri(a), None, "{:?}", a);
            for flutter in [false, true] {
                assert!(!is_ui_client_args(&s(&[a]), flutter), "{:?}", a);
            }
        }
        assert_eq!(LINK_SCHEMES, ["rustdesk://", "cmeasyrust://"]);
    }
}
