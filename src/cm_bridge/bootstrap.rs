// CMEasyRust: one-shot request bootstrap (CMRD bootstrap ABI v2, JSON).
//
// Purpose:
// C-Monitor starts the CM root (`--cm-service` or `--cm-server`) with one
// versioned JSON payload in `CMRD_BOOTSTRAP_JSON`. The payload separates:
//
//   bridge-owned fields      abi, request.password
//   launch policy            launch.*          (consumed by C-Monitor, ignored here)
//   server RustDesk profile  rustdesk.defaults / rustdesk.overrides
//                            (opaque map<string,string> per layer)
//
// The bridge validates only what it owns (abi, password format), stores
// the password through the stock permanent-password API, and writes the
// server profile verbatim into the stock persistent config of this
// installation (`managed_config.rs`), with the hard CM policy (`policy.rs`)
// applied last and everything verified through the stock getters. Stock
// RustDesk and its children then read that config by themselves.
//
// Invariants (rev 5):
// A2  argv selects the role; the environment never does. A CM root with a
//     missing or invalid payload is a fatal start-up error; other roles
//     ignore the payload entirely.
// A3  `CMRD_BOOTSTRAP_JSON` is removed by the root sequence after
//     PRE_CONNECT ACK, before the stock runtime (`strip_env()`); never
//     inside `run()`.
// A4  bootstrap precedes keypair renewal and PRE_CONNECT; the password does
//     not outlive `run()`.
// A5  durable verification: every write goes through a stock helper that
//     stores, reloads the persisted file and compares (`managed_config`);
//     the password helper verifies the persisted hash authenticates it.
//
// Forward compatibility: unknown top-level or nested fields are ignored;
// unknown RustDesk option keys are inserted into their map untouched.
// Breaking envelope changes bump `abi`.

use super::managed_config::{self, ConfigStore, Layer, OptionMap, Profile};
use serde::Deserialize;
use std::collections::BTreeMap;

/// Environment variable carrying the payload (frozen).
pub const ENV_BOOTSTRAP_JSON: &str = "CMRD_BOOTSTRAP_JSON";

/// The only bootstrap ABI understood by this build.
pub const ABI_VERSION: u32 = 2;

/// Request password format: 16 CSPRNG bytes as lower-case hex.
const PASSWORD_LEN: usize = 32;

/// CM root roles selected by `argv[1]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmRole {
    /// Console/current-session orchestrator (`--cm-service`).
    Service,
    /// Network server placed directly into a selected session (`--cm-server`).
    Server,
}

impl CmRole {
    pub const ARG_SERVICE: &'static str = "--cm-service";
    pub const ARG_SERVER: &'static str = "--cm-server";

    /// Role of this process from the arguments following the executable.
    /// `None` for every non-CM role (manual GUI, `--server`, `--cm`, ...).
    pub fn from_args(args: &[String]) -> Option<CmRole> {
        match args.first().map(String::as_str) {
            Some(Self::ARG_SERVICE) => Some(CmRole::Service),
            Some(Self::ARG_SERVER) => Some(CmRole::Server),
            _ => None,
        }
    }
}

// --- wire form -------------------------------------------------------------

#[derive(Deserialize)]
struct Envelope {
    abi: u32,
    request: Request,
    #[serde(default)]
    rustdesk: Option<RustDeskProfile>,
    /// D5 v3.4: session end policy (C-Monitor-owned). Read leniently: a
    /// wrong type never fails the payload, it falls back to the defaults.
    #[serde(default)]
    session: Option<serde_json::Value>,
    // `launch` and any other field: ignored by the bridge on purpose.
}

/// `session` object -> policy; each missing/invalid value takes its default.
fn session_policy(v: Option<&serde_json::Value>) -> super::session::SessionPolicy {
    let obj = v.and_then(|v| v.as_object());
    let get = |k: &str| obj.and_then(|o| o.get(k));
    super::session::SessionPolicy::from_parts(
        get("end_on_close").and_then(|x| x.as_bool()),
        get("reconnect_grace_s").and_then(|x| x.as_u64()),
        get("idle_timeout_s").and_then(|x| x.as_u64()),
    )
}

#[derive(Deserialize)]
struct Request {
    password: String,
}

/// Values are `map<string,string>` by contract: serde rejects any
/// non-string JSON value, so no number/bool coercion can slip through.
#[derive(Deserialize, Default)]
struct LayerMaps {
    #[serde(default)]
    settings: Option<OptionMap>,
    #[serde(default)]
    display: Option<OptionMap>,
    #[serde(default)]
    local: Option<OptionMap>,
}

#[derive(Deserialize, Default)]
struct RustDeskProfile {
    #[serde(default)]
    defaults: Option<LayerMaps>,
    #[serde(default)]
    overrides: Option<LayerMaps>,
}

impl LayerMaps {
    fn into_profile_maps(self) -> BTreeMap<Layer, OptionMap> {
        let mut m = BTreeMap::new();
        if let Some(x) = self.settings {
            m.insert(Layer::Settings, x);
        }
        if let Some(x) = self.display {
            m.insert(Layer::Display, x);
        }
        if let Some(x) = self.local {
            m.insert(Layer::Local, x);
        }
        m
    }
}

// --- parsed form -----------------------------------------------------------

/// Validated payload. The password is deliberately not `Debug`.
pub struct Bootstrap {
    password: String,
    pub profile: Profile,
    pub session: super::session::SessionPolicy,
}

impl std::fmt::Debug for Bootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bootstrap")
            .field("password", &"<redacted>")
            .field("profile", &self.profile)
            .field("session", &self.session)
            .finish()
    }
}

/// Bootstrap failure. Never carries the password value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    MissingPayload,
    Malformed(String),
    UnsupportedAbi(u32),
    InvalidPassword,
    PasswordRejected,
    NotEffective(String),
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootstrapError::MissingPayload => {
                write!(f, "bootstrap payload missing: {}", ENV_BOOTSTRAP_JSON)
            }
            BootstrapError::Malformed(e) => write!(f, "bootstrap payload not valid: {}", e),
            BootstrapError::UnsupportedAbi(v) => write!(f, "bootstrap ABI not supported: {}", v),
            BootstrapError::InvalidPassword => write!(f, "request password format invalid"),
            BootstrapError::PasswordRejected => {
                write!(f, "permanent password rejected by config")
            }
            BootstrapError::NotEffective(e) => write!(f, "{}", e),
        }
    }
}

/// Request password: exactly 32 lower-case hex digits (CM ABI invariant,
/// not a RustDesk option).
fn is_valid_password(v: &str) -> bool {
    v.len() == PASSWORD_LEN
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses and validates the payload text. Only bridge-owned fields are
/// validated; RustDesk option names and values are passed through verbatim.
pub fn parse_payload(text: &str) -> Result<Bootstrap, BootstrapError> {
    let env: Envelope = serde_json::from_str(text).map_err(|e| {
        // serde messages quote offending *values* for type errors; keep the
        // error limited to the position so a password can never be echoed.
        BootstrapError::Malformed(format!("line {} column {}", e.line(), e.column()))
    })?;
    if env.abi != ABI_VERSION {
        return Err(BootstrapError::UnsupportedAbi(env.abi));
    }
    if !is_valid_password(&env.request.password) {
        return Err(BootstrapError::InvalidPassword);
    }
    let session = session_policy(env.session.as_ref());
    let rd = env.rustdesk.unwrap_or_default();
    let profile = Profile {
        defaults: rd.defaults.unwrap_or_default().into_profile_maps(),
        overrides: rd.overrides.unwrap_or_default().into_profile_maps(),
    };
    Ok(Bootstrap {
        password: env.request.password,
        profile,
        session,
    })
}

/// Reads the payload from the process environment.
pub fn from_process_env() -> Result<Bootstrap, BootstrapError> {
    let text = std::env::var(ENV_BOOTSTRAP_JSON).map_err(|_| BootstrapError::MissingPayload)?;
    parse_payload(&text)
}

/// Applies a parsed payload: the working config (server profile + hard
/// policy) into the stock persistent config, verified, then the password
/// through the stock auth API.
pub fn apply(b: &Bootstrap, store: &dyn ConfigStore) -> Result<(), BootstrapError> {
    managed_config::apply_profile(&b.profile, store)
        .map_err(|e| BootstrapError::NotEffective(e.to_string()))?;
    store
        .set_permanent_password(&b.password)
        .map_err(|_| BootstrapError::PasswordRejected)
}

/// Root-side bootstrap for a CM role: parse, validate, apply, verify.
/// The payload - the password included - is dropped here; the caller only
/// learns whether the runtime now carries the request. Stripping the
/// environment is the caller's explicit later step (A4: after ACK).
pub fn run(store: &dyn ConfigStore) -> Result<(), BootstrapError> {
    let b = from_process_env()?;
    apply(&b, store)?;
    super::session::set_policy(b.session);
    Ok(())
}

/// Removes the bootstrap payload from the process environment (A3).
/// Returns true if it was present.
pub fn strip_env() -> bool {
    let present = std::env::var_os(ENV_BOOTSTRAP_JSON).is_some();
    if present {
        std::env::remove_var(ENV_BOOTSTRAP_JSON);
    }
    present
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::cm_bridge::session::SessionPolicy;

    const PW: &str = "0123456789abcdef0123456789abcdef";

    // SS-B1..B4: `session` in the payload (D5 v3.4)
    #[test]
    fn session_from_payload() {
        let b = parse_payload(&format!(r#"{{"abi":2,"request":{{"password":"{}"}}}}"#, PW)).unwrap();
        assert_eq!(b.session, SessionPolicy::default());
        let b = parse_payload(&format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"session":{{"end_on_close":false,"reconnect_grace_s":15,"idle_timeout_s":120}}}}"#,
            PW
        ))
        .unwrap();
        assert_eq!(b.session, SessionPolicy { end_on_close: false, reconnect_grace_s: 15, idle_timeout_s: 120 });
        // wrong types / ranges never fail the payload, they take defaults
        let b = parse_payload(&format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"session":{{"end_on_close":"no","reconnect_grace_s":-5,"idle_timeout_s":999999}}}}"#,
            PW
        ))
        .unwrap();
        assert_eq!(b.session, SessionPolicy::default());
        let b = parse_payload(&format!(r#"{{"abi":2,"request":{{"password":"{}"}},"session":7}}"#, PW)).unwrap();
        assert_eq!(b.session, SessionPolicy::default());
    }
}

#[cfg(test)]
mod tests {
    use super::super::managed_config::test_support::MemStore;
    use super::*;
    use std::sync::Mutex;

    /// Tests that touch the process environment are serialised.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const PW: &str = "0123456789abcdef0123456789abcdef";

    fn minimal() -> String {
        format!(
            r#"{{"abi":2,"launch":{{"client":"flutter"}},"request":{{"password":"{}"}},
                "rustdesk":{{"overrides":{{"settings":{{"custom-rendezvous-server":"xyz","relay-server":"r:1","key":"k"}}}}}}}}"#,
            PW
        )
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    // BS-J1: role is argv-only; non-CM roles never parse the payload.
    #[test]
    fn role_is_selected_by_argv_only() {
        assert_eq!(CmRole::from_args(&args(&[])), None);
        assert_eq!(CmRole::from_args(&args(&["--server"])), None);
        assert_eq!(
            CmRole::from_args(&args(&["--cm-service"])),
            Some(CmRole::Service)
        );
        assert_eq!(
            CmRole::from_args(&args(&["--cm-server"])),
            Some(CmRole::Server)
        );
        assert_eq!(CmRole::from_args(&args(&["--tray", "--cm-service"])), None);
    }

    // BS-J2
    #[test]
    fn missing_payload_is_fatal() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var(ENV_BOOTSTRAP_JSON);
        assert!(matches!(
            from_process_env(),
            Err(BootstrapError::MissingPayload)
        ));
    }

    // BS-J3
    #[test]
    fn malformed_json_is_fatal() {
        for t in [
            "",
            "{",
            "[]",
            "null",
            r#"{"abi":2}"#,
            r#"{"abi":2,"request":{}}"#,
        ] {
            assert!(
                matches!(parse_payload(t), Err(BootstrapError::Malformed(_))),
                "{:?}",
                t
            );
        }
        // map<string,string> contract: non-string values are structural errors
        let t = format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"rustdesk":{{"overrides":{{"settings":{{"custom-fps":30}}}}}}}}"#,
            PW
        );
        assert!(matches!(
            parse_payload(&t),
            Err(BootstrapError::Malformed(_))
        ));
        let t = format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"rustdesk":{{"overrides":{{"settings":{{"x":true}}}}}}}}"#,
            PW
        );
        assert!(matches!(
            parse_payload(&t),
            Err(BootstrapError::Malformed(_))
        ));
    }

    // BS-J4
    #[test]
    fn wrong_abi_is_fatal() {
        let t = format!(r#"{{"abi":1,"request":{{"password":"{}"}}}}"#, PW);
        assert_eq!(
            parse_payload(&t).err(),
            Some(BootstrapError::UnsupportedAbi(1))
        );
        let t = format!(r#"{{"abi":3,"request":{{"password":"{}"}}}}"#, PW);
        assert_eq!(
            parse_payload(&t).err(),
            Some(BootstrapError::UnsupportedAbi(3))
        );
    }

    // BS-J5: request.password is the only required bridge field
    #[test]
    fn missing_bridge_field_is_fatal() {
        assert!(matches!(
            parse_payload(r#"{"abi":2,"request":{"other":1}}"#),
            Err(BootstrapError::Malformed(_))
        ));
        assert!(matches!(
            parse_payload(r#"{"abi":2}"#),
            Err(BootstrapError::Malformed(_))
        ));
    }

    // BS-J6
    #[test]
    fn invalid_password_is_fatal() {
        for pw in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
        ] {
            let t = format!(r#"{{"abi":2,"request":{{"password":"{}"}}}}"#, pw);
            assert_eq!(
                parse_payload(&t).err(),
                Some(BootstrapError::InvalidPassword),
                "{:?}",
                pw
            );
        }
    }

    // BS-J7: unknown additive fields anywhere are ignored
    #[test]
    fn unknown_additive_fields_are_ignored() {
        let t = format!(
            r#"{{"abi":2,"future_top":[1,2],"launch":{{"client":"flipper","executable":"x\\y.exe","z":1}},
                "request":{{"password":"{}","extra":"e"}},
                "rustdesk":{{"future_tier":{{}},"overrides":{{"settings":{{}},"future_layer":{{}}}}}}}}"#,
            PW
        );
        let b = parse_payload(&t).unwrap();
        assert!(b.profile.defaults.is_empty());
        assert!(b
            .profile
            .overrides
            .get(&Layer::Settings)
            .unwrap()
            .is_empty());
    }

    // BS-J8 / BS-J9: options are opaque and land in the selected map
    #[test]
    fn options_are_opaque_and_routed_by_layer() {
        let t = format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"rustdesk":{{
                "defaults":{{"settings":{{"image-quality":"balanced"}},"display":{{"codec-preference":"h264"}}}},
                "overrides":{{"settings":{{"custom-rendezvous-server":"xyz","relay-server":"not an address at all","key":"not base64"}},
                              "local":{{"future-local":"v"}}}}}}}}"#,
            PW
        );
        let b = parse_payload(&t).unwrap();
        assert_eq!(
            b.profile.defaults[&Layer::Settings]["image-quality"],
            "balanced"
        );
        assert_eq!(
            b.profile.defaults[&Layer::Display]["codec-preference"],
            "h264"
        );
        assert_eq!(
            b.profile.overrides[&Layer::Settings]["relay-server"],
            "not an address at all"
        );
        assert_eq!(b.profile.overrides[&Layer::Settings]["key"], "not base64");
        assert_eq!(b.profile.overrides[&Layer::Local]["future-local"], "v");
        let st = MemStore::new();
        assert_eq!(apply(&b, &st), Ok(()));
        assert_eq!(
            st.effective(Layer::Settings, "relay-server"),
            "not an address at all"
        );
        assert_eq!(st.effective(Layer::Local, "future-local"), "v");
        assert_eq!(st.effective(Layer::Settings, "allow-websocket"), "Y"); // hard policy applied
    }

    // BS-J10 / DBG-1..3: no secret anywhere in Debug/Display/errors, profile values included
    #[test]
    fn secret_never_printed() {
        let b = parse_payload(&minimal()).unwrap();
        assert!(!format!("{:?}", b).contains(PW));
        let t = format!(
            r#"{{"abi":2,"request":{{"password":"{}"}},"rustdesk":{{"overrides":{{"settings":{{"proxy-password":"s3cr3t","api-token":"abc123"}}}}}}}}"#,
            PW
        );
        let b2 = parse_payload(&t).unwrap();
        let d = format!("{:?}", b2);
        assert!(d.contains("proxy-password") && d.contains("api-token"));
        assert!(!d.contains(PW) && !d.contains("s3cr3t") && !d.contains("abc123"));
        // malformed error for a type error at the password position must not echo the value
        let t = format!(
            r#"{{"abi":2,"request":{{"password":{}}}}}"#,
            12345678901234567890u64
        );
        let e = parse_payload(&t).unwrap_err();
        assert!(!format!("{}", e).contains("1234567890"));
    }

    // minimal first-deployment payload end-to-end through apply()
    #[test]
    fn minimal_payload_applies() {
        let b = parse_payload(&minimal()).unwrap();
        let st = MemStore::new();
        assert_eq!(apply(&b, &st), Ok(()));
        assert_eq!(st.password_calls.get(), 1);
        assert_eq!(
            st.effective(Layer::Settings, "custom-rendezvous-server"),
            "xyz"
        );
        assert_eq!(
            st.effective(Layer::Settings, "verification-method"),
            "use-permanent-password"
        );
        assert_eq!(st.effective(Layer::Local, "enable-udp-punch"), "N");
    }

    #[test]
    fn rejected_password_is_fatal() {
        let b = parse_payload(&minimal()).unwrap();
        let st = MemStore::new();
        st.password_ok.set(false);
        assert_eq!(apply(&b, &st), Err(BootstrapError::PasswordRejected));
    }

    // CFG-M3 ordering within apply(): config written and verified before the password
    #[test]
    fn config_not_effective_stops_before_password() {
        let b = parse_payload(&minimal()).unwrap();
        let st = MemStore::new();
        st.fail_layers.borrow_mut().push(Layer::Settings);
        assert!(matches!(
            apply(&b, &st),
            Err(BootstrapError::NotEffective(_))
        ));
        assert_eq!(st.password_calls.get(), 0);
    }

    // BS-J11 (half): run() does not strip; strip_env() removes exactly the payload
    #[test]
    fn run_does_not_strip_and_strip_env_removes_payload() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var(ENV_BOOTSTRAP_JSON, minimal());
        std::env::set_var("CMRD_UNRELATED_TEST", "keep");
        let r = run(&MemStore::new());
        assert_eq!(r, Ok(()));
        assert!(
            std::env::var(ENV_BOOTSTRAP_JSON).is_ok(),
            "run() must not strip"
        );
        assert!(strip_env());
        assert!(std::env::var(ENV_BOOTSTRAP_JSON).is_err());
        assert!(!strip_env());
        assert_eq!(std::env::var("CMRD_UNRELATED_TEST").unwrap(), "keep");
        std::env::remove_var("CMRD_UNRELATED_TEST");
    }
}
