// CMEasyRust: managed stock config for a CM request (rev 5 addendum).
//
// Purpose:
// Before the stock runtime starts, the CM root prepares the stock RustDesk
// *persistent* configuration of this installation (APP_NAME namespace) to
// the state the request needs. Afterwards stock RustDesk reads, propagates
// and manages that configuration by itself - children included. There is
// no CM-specific root->child handoff and no CM config engine.
//
// Precedence (addendum §6):
//
//   BASE (empty, stock defaults)
//     + server profile (defaults, then overrides; opaque key/value)
//     + CM hard policy (last; protected keys win)
//   = working stock config, written through stock replace-and-store APIs
//
// Every request starts from BASE: the whole option map of each layer is
// replaced, so a key sent by request 1 and absent in request 2 does not
// survive (CFG-M1). CMEasyRust config is managed state of C-Monitor, not
// user preferences; nothing is merged with or restored from a previous
// state.
//
// Durability (addendum oponentúra §2-§7): stock `store()` only logs a
// failed write and the stock getters read the process cache, so "root sees
// the new config" is not "a new stock process loads it". Every write below
// goes through a `*_durable` helper in hbb_common that stores, reloads the
// persisted file independently of the cache and compares (hbb_common
// patch, CMEasyRust-marked):
//   settings  Config::set_options_durable            (Config2.options, file "2")
//   local     LocalConfig::set_options_durable       (file "_local")
//   display   UserDefaultConfig::set_options_durable (file "_default")
//   proxy     Config::set_socks_durable              (Config2.socks; stock keys
//             proxy-url/-username/-password are routed here, see split_proxy)
//   password  Config::set_permanent_password_durable (persisted hash+salt verified)
//
// Logging: option *names* only, never values; errors name layer/reason only.

use hbb_common::log;
use std::collections::BTreeMap;

/// Stock option map families (persisted files: config2 / _local / _default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Layer {
    /// `Config2.options`; read via `Config::get_option`.
    Settings,
    /// `UserDefaultConfig.options`; read via `UserDefaultConfig::load().get`.
    Display,
    /// `LocalConfig.options`; read via `LocalConfig::get_option`.
    Local,
}

impl Layer {
    pub const ALL: [Layer; 3] = [Layer::Settings, Layer::Display, Layer::Local];

    pub fn name(self) -> &'static str {
        match self {
            Layer::Settings => "settings",
            Layer::Display => "display",
            Layer::Local => "local",
        }
    }
}

/// Opaque `map<string,string>` for one layer, exactly as sent by the server.
pub type OptionMap = BTreeMap<String, String>;

/// Server profile as parsed from the bootstrap payload. In the managed
/// model both tiers are persisted; `overrides` are merged after `defaults`
/// so they win on the same key. The split is kept in the wire format for
/// forward compatibility only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub defaults: BTreeMap<Layer, OptionMap>,
    pub overrides: BTreeMap<Layer, OptionMap>,
}

/// Server-driven values never reach `Debug`/log text: only layer names,
/// key names and counts are printed.
impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn keys(m: &BTreeMap<Layer, OptionMap>) -> Vec<String> {
            m.iter()
                .map(|(l, o)| {
                    format!(
                        "{}[{}]: {:?}",
                        l.name(),
                        o.len(),
                        o.keys().collect::<Vec<_>>()
                    )
                })
                .collect()
        }
        f.debug_struct("Profile")
            .field("defaults", &keys(&self.defaults))
            .field("overrides", &keys(&self.overrides))
            .finish()
    }
}

/// Stock proxy state. The server addresses it with the stock custom-client
/// key names (`proxy-url`, `proxy-username`, `proxy-password`,
/// hbb_common `keys::OPTION_PROXY_*`); the persisted representation is
/// `Config2.socks`, which is what `Config::get_socks()` / `is_proxy()` read.
pub const KEY_PROXY_URL: &str = "proxy-url";
pub const KEY_PROXY_USERNAME: &str = "proxy-username";
pub const KEY_PROXY_PASSWORD: &str = "proxy-password";

/// Proxy triple extracted from the settings working map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proxy {
    pub url: String,
    pub username: String,
    pub password: String,
}

/// Minimal view of the stock persistent config used by the bootstrap.
/// Every method has durable semantics: store through the stock path,
/// reload the persisted state independently of the process cache, compare.
/// Production delegates to the `*_durable` helpers in `hbb_common::config`;
/// tests substitute an in-memory store.
pub trait ConfigStore {
    /// Value of `key` in the stock process-local OVERWRITE_* map of `layer`
    /// (populated by the signed custom-client config), if any.
    fn overwrite_value(&self, layer: Layer, key: &str) -> Option<String>;
    /// Replaces the whole option map of `layer`; Ok only if persisted.
    fn replace_options(&self, layer: Layer, options: &OptionMap) -> Result<(), String>;
    /// Sets (or clears) the stock proxy state; Ok only if persisted.
    fn set_proxy(&self, proxy: Option<&Proxy>) -> Result<(), String>;
    /// Stock permanent password; Ok only if the persisted storage
    /// authenticates `value`.
    fn set_permanent_password(&self, value: &str) -> Result<(), String>;
}

/// `ConfigStore` backed by the durable `hbb_common::config` helpers.
pub struct StockConfig;

impl ConfigStore for StockConfig {
    fn overwrite_value(&self, layer: Layer, key: &str) -> Option<String> {
        use hbb_common::config::*;
        let map = match layer {
            Layer::Settings => &*OVERWRITE_SETTINGS,
            Layer::Display => &*OVERWRITE_DISPLAY_SETTINGS,
            Layer::Local => &*OVERWRITE_LOCAL_SETTINGS,
        };
        map.read().unwrap().get(key).cloned()
    }

    fn replace_options(&self, layer: Layer, options: &OptionMap) -> Result<(), String> {
        use hbb_common::config::*;
        let map: std::collections::HashMap<String, String> = options
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        match layer {
            Layer::Settings => Config::set_options_durable(map),
            Layer::Local => LocalConfig::set_options_durable(map),
            Layer::Display => UserDefaultConfig::set_options_durable(map),
        }
        .map_err(|e| e.to_string())
    }

    fn set_proxy(&self, proxy: Option<&Proxy>) -> Result<(), String> {
        use hbb_common::config::*;
        let socks = proxy.map(|p| Socks5Server {
            proxy: p.url.clone(),
            username: p.username.clone(),
            password: p.password.clone(),
        });
        Config::set_socks_durable(socks).map_err(|e| e.to_string())
    }

    fn set_permanent_password(&self, value: &str) -> Result<(), String> {
        hbb_common::config::Config::set_permanent_password_durable(value).map_err(|e| e.to_string())
    }
}

/// Durable-store failure. Carries the layer and the helper's reason only -
/// never option values - so that a secret-bearing option (proxy password,
/// ...) cannot leak through logs. The stock helpers report "not persisted"
/// conditions without echoing values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError {
    pub what: &'static str,
    pub reason: String,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "managed config: {} not persisted: {}",
            self.what, self.reason
        )
    }
}

/// Builds the working map of one layer: server defaults, then server
/// overrides, then the hard CM policy.
pub fn working_map(p: &Profile, layer: Layer) -> OptionMap {
    let mut m = OptionMap::new();
    if let Some(d) = p.defaults.get(&layer) {
        m.extend(d.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    if let Some(o) = p.overrides.get(&layer) {
        m.extend(o.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    for r in super::policy::HARD_POLICY {
        if r.layer == layer {
            m.insert(r.key.to_owned(), r.value.to_owned());
        }
    }
    m
}

/// Splits the stock proxy keys out of the settings map: stock persists the
/// proxy as `Config2.socks`, not as options, so the keys are routed to the
/// socks seam and removed from the option map. `proxy-url` absent means
/// "no proxy" for this request (the previous request's proxy is cleared).
pub fn split_proxy(settings: &mut OptionMap) -> Option<Proxy> {
    let url = settings.remove(KEY_PROXY_URL);
    let username = settings.remove(KEY_PROXY_USERNAME).unwrap_or_default();
    let password = settings.remove(KEY_PROXY_PASSWORD).unwrap_or_default();
    url.filter(|u| !u.is_empty()).map(|url| Proxy {
        url,
        username,
        password,
    })
}

/// Option names whose values are never logged (RemoteAgent-style rule).
pub fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("pass") || k.contains("secret") || k.contains("token") || k == "key"
}

/// Hard policy vs. stock custom-client overrides. Stock `purify_options`
/// drops a persisted key that is present in the process-local OVERWRITE_*
/// map, and the effective getter then returns the OVERWRITE value, so a
/// signed `custom.txt` carrying a conflicting value would silently defeat
/// the hard policy. The bootstrap does not fight the custom client: a
/// conflict is fatal (fail closed); an absent or equal override is fine.
pub fn check_hard_policy_conflicts(store: &dyn ConfigStore) -> Result<(), StoreError> {
    for r in super::policy::HARD_POLICY {
        if let Some(v) = store.overwrite_value(r.layer, r.key) {
            if v != r.value {
                return Err(StoreError {
                    what: r.layer.name(),
                    reason: format!(
                        "custom-client override of hard policy key {:?} conflicts",
                        r.key
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Writes the working maps of all layers and the proxy state through the
/// durable stock seams (store + independent reload + compare inside each
/// helper). Any failure is a hard failure (addendum §26); nothing later in
/// the root sequence may run on a config a new process would not load.
pub fn apply_profile(p: &Profile, store: &dyn ConfigStore) -> Result<(), StoreError> {
    check_hard_policy_conflicts(store)?;
    let mut settings = working_map(p, Layer::Settings);
    let proxy = split_proxy(&mut settings);
    let layers = [
        (Layer::Settings, settings),
        (Layer::Display, working_map(p, Layer::Display)),
        (Layer::Local, working_map(p, Layer::Local)),
    ];
    for (layer, m) in &layers {
        log::info!(
            "CMEasyRust: managed {} config: {} option(s): {:?}",
            layer.name(),
            m.len(),
            m.keys().collect::<Vec<_>>()
        );
        store
            .replace_options(*layer, m)
            .map_err(|reason| StoreError {
                what: layer.name(),
                reason,
            })?;
    }
    log::info!(
        "CMEasyRust: managed proxy: {}",
        if proxy.is_some() { "set" } else { "none" }
    );
    store
        .set_proxy(proxy.as_ref())
        .map_err(|reason| StoreError {
            what: "proxy",
            reason,
        })?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// In-memory store with durable-like semantics: replace whole map,
    /// optional simulated persistence failure per layer, proxy slot.
    #[derive(Default)]
    pub struct MemStore {
        pub maps: RefCell<BTreeMap<Layer, OptionMap>>,
        pub proxy: RefCell<Option<Proxy>>,
        pub replaces: RefCell<Vec<Layer>>,
        pub password: RefCell<Option<String>>,
        pub password_ok: Cell<bool>,
        pub password_calls: Cell<usize>,
        /// layers whose persistence is simulated to fail
        pub fail_layers: RefCell<Vec<Layer>>,
        /// simulated stock OVERWRITE_* maps (custom client)
        pub overwrite: RefCell<BTreeMap<(Layer, String), String>>,
    }

    impl MemStore {
        pub fn new() -> Self {
            let s = MemStore::default();
            s.password_ok.set(true);
            s
        }
        pub fn effective(&self, layer: Layer, key: &str) -> String {
            self.maps
                .borrow()
                .get(&layer)
                .and_then(|m| m.get(key).cloned())
                .unwrap_or_default()
        }
    }

    impl ConfigStore for MemStore {
        fn overwrite_value(&self, layer: Layer, key: &str) -> Option<String> {
            self.overwrite
                .borrow()
                .get(&(layer, key.to_owned()))
                .cloned()
        }
        fn replace_options(&self, layer: Layer, options: &OptionMap) -> Result<(), String> {
            self.replaces.borrow_mut().push(layer);
            if self.fail_layers.borrow().contains(&layer) {
                return Err("simulated write failure".into());
            }
            self.maps.borrow_mut().insert(layer, options.clone());
            Ok(())
        }
        fn set_proxy(&self, proxy: Option<&Proxy>) -> Result<(), String> {
            *self.proxy.borrow_mut() = proxy.cloned();
            Ok(())
        }
        fn set_permanent_password(&self, value: &str) -> Result<(), String> {
            self.password_calls.set(self.password_calls.get() + 1);
            if self.password_ok.get() {
                *self.password.borrow_mut() = Some(value.to_owned());
                Ok(())
            } else {
                Err("rejected".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MemStore;
    use super::*;

    fn profile(overrides: &[(&str, &str)], defaults: &[(&str, &str)]) -> Profile {
        let mut p = Profile::default();
        p.overrides.insert(
            Layer::Settings,
            overrides
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        p.defaults.insert(
            Layer::Settings,
            defaults
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        p
    }

    // CFG-M1: request 2 without B must not keep B from request 1
    #[test]
    fn stale_option_does_not_survive_next_request() {
        let s = MemStore::new();
        let r1 = profile(&[("A", "1"), ("B", "2")], &[]);
        assert_eq!(apply_profile(&r1, &s), Ok(()));
        assert_eq!(s.effective(Layer::Settings, "B"), "2");
        let r2 = profile(&[("A", "3")], &[]);
        assert_eq!(apply_profile(&r2, &s), Ok(()));
        assert_eq!(s.effective(Layer::Settings, "A"), "3");
        assert_eq!(s.effective(Layer::Settings, "B"), "");
        // every layer is replaced on every request, even when the server sent nothing for it
        assert_eq!(s.replaces.borrow().len(), 6);
    }

    // CFG-M2 / CFG-P3 / CFG-P5: hard policy beats server values, in the right layer
    #[test]
    fn hard_policy_beats_server_values() {
        let s = MemStore::new();
        let mut p = profile(
            &[
                ("disable-udp", "N"),
                ("allow-websocket", "N"),
                ("direct-server", "Y"),
            ],
            &[("enable-lan-discovery", "Y")],
        );
        p.overrides.insert(
            Layer::Local,
            [("enable-udp-punch".to_string(), "Y".to_string())].into(),
        );
        assert_eq!(apply_profile(&p, &s), Ok(()));
        assert_eq!(s.effective(Layer::Settings, "disable-udp"), "Y");
        assert_eq!(s.effective(Layer::Settings, "allow-websocket"), "Y");
        assert_eq!(s.effective(Layer::Settings, "direct-server"), "N");
        assert_eq!(s.effective(Layer::Settings, "enable-lan-discovery"), "N");
        assert_eq!(s.effective(Layer::Local, "enable-udp-punch"), "N");
        assert_eq!(s.effective(Layer::Local, "enable-ipv6-punch"), "N");
        assert_eq!(s.effective(Layer::Settings, "enable-udp-punch"), ""); // not in the wrong layer
    }

    // Rust batch 2: a server profile cannot reopen click-accept or a temporary password
    #[test]
    fn password_only_authorization_beats_server_values() {
        for mode in ["both", "click", ""] {
            let s = MemStore::new();
            let p = profile(
                &[
                    ("approve-mode", mode),
                    ("verification-method", "use-temporary-password"),
                ],
                &[("approve-mode", "click")],
            );
            assert_eq!(apply_profile(&p, &s), Ok(()));
            assert_eq!(s.effective(Layer::Settings, "approve-mode"), "password", "mode {:?}", mode);
            assert_eq!(
                s.effective(Layer::Settings, "verification-method"),
                "use-permanent-password"
            );
        }
    }

    // overrides win over defaults on the same key; unknown keys pass verbatim
    #[test]
    fn overrides_win_over_defaults_and_unknown_keys_pass() {
        let s = MemStore::new();
        let mut p = profile(
            &[("image-quality", "best")],
            &[("image-quality", "balanced")],
        );
        p.defaults.insert(
            Layer::Display,
            [(
                "future-option-from-rustdesk-2028".to_string(),
                "42".to_string(),
            )]
            .into(),
        );
        assert_eq!(apply_profile(&p, &s), Ok(()));
        assert_eq!(s.effective(Layer::Settings, "image-quality"), "best");
        assert_eq!(
            s.effective(Layer::Display, "future-option-from-rustdesk-2028"),
            "42"
        );
    }

    // proxy keys are routed to the stock socks seam and removed from options;
    // absent proxy-url clears a previous proxy
    #[test]
    fn proxy_keys_route_to_socks_and_clear_when_absent() {
        let s = MemStore::new();
        let p = profile(
            &[
                ("proxy-url", "socks5://proxy.local:1080"),
                ("proxy-username", "u"),
                ("proxy-password", "p"),
                ("relay-server", "r"),
            ],
            &[],
        );
        assert_eq!(apply_profile(&p, &s), Ok(()));
        assert_eq!(
            *s.proxy.borrow(),
            Some(Proxy {
                url: "socks5://proxy.local:1080".into(),
                username: "u".into(),
                password: "p".into()
            })
        );
        assert_eq!(s.effective(Layer::Settings, "proxy-url"), "");
        assert_eq!(s.effective(Layer::Settings, "proxy-password"), "");
        assert_eq!(s.effective(Layer::Settings, "relay-server"), "r");
        // username/password without url = no proxy
        let p2 = profile(&[("proxy-password", "p")], &[]);
        assert_eq!(apply_profile(&p2, &s), Ok(()));
        assert_eq!(*s.proxy.borrow(), None);
    }

    // persistence failure is fatal and the error carries no option values (LOG-4)
    #[test]
    fn persistence_failure_is_fatal_without_leaking_values() {
        let s = MemStore::new();
        s.fail_layers.borrow_mut().push(Layer::Local);
        let mut p = profile(&[("proxy-password", "s3cr3t")], &[]);
        p.overrides.insert(
            Layer::Local,
            [("x".to_string(), "v4lue".to_string())].into(),
        );
        let e = apply_profile(&p, &s).unwrap_err();
        assert_eq!(e.what, "local");
        let msg = format!("{} {:?}", e, e);
        assert!(!msg.contains("s3cr3t") && !msg.contains("v4lue"));
    }

    // HP-1 absent / HP-2 equal / HP-3 conflicting / HP-4 no values in error
    #[test]
    fn hard_policy_vs_custom_client_overwrite() {
        let s = MemStore::new();
        assert_eq!(apply_profile(&Profile::default(), &s), Ok(())); // HP-1
        s.overwrite
            .borrow_mut()
            .insert((Layer::Settings, "allow-websocket".into()), "Y".into());
        s.overwrite
            .borrow_mut()
            .insert((Layer::Local, "enable-udp-punch".into()), "N".into());
        assert_eq!(apply_profile(&Profile::default(), &s), Ok(())); // HP-2
        s.overwrite
            .borrow_mut()
            .insert((Layer::Local, "enable-ipv6-punch".into()), "Y".into());
        let e = apply_profile(&Profile::default(), &s).unwrap_err(); // HP-3
        assert_eq!(e.what, "local");
        assert!(e.reason.contains("enable-ipv6-punch"));
        assert!(
            s.replaces.borrow().len() == 6,
            "conflict must stop before any write"
        );
        let msg = format!("{} {:?}", e, e); // HP-4
        assert!(!msg.contains("\"Y\"") && !msg.contains("\"N\""));
    }

    // DBG-1 / DBG-2: Profile Debug prints keys and counts only
    #[test]
    fn profile_debug_never_prints_values() {
        let mut p = profile(
            &[("proxy-password", "s3cr3t"), ("api-token", "abc123")],
            &[],
        );
        p.defaults.insert(
            Layer::Local,
            [("future-cred".to_string(), "zzz999".to_string())].into(),
        );
        let d = format!("{:?}", p);
        assert!(d.contains("proxy-password") && d.contains("api-token"));
        assert!(!d.contains("s3cr3t") && !d.contains("abc123") && !d.contains("zzz999"));
    }

    #[test]
    fn sensitive_key_detection() {
        for k in [
            "proxy-password",
            "PASSWORD",
            "api-token",
            "key",
            "client_secret",
        ] {
            assert!(is_sensitive_key(k), "{}", k);
        }
        for k in ["relay-server", "image-quality", "keyboard-mode"] {
            assert!(!is_sensitive_key(k), "{}", k);
        }
    }
}
