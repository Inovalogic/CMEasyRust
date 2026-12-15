// CMEasyRust: deployment identity (sidecar appid -> InstanceKey / APP_NAME).
//
// Purpose:
// A sidecar `cmeasyrustcnf.json` next to the executable selects the installation
// identity. Without one, a standalone portable process uses CMEasyRust (empty
// appid); CM roots and CM network children still require the sidecar. Identity
// selects the config namespace (APP_NAME) and the CM object / pipe InstanceKey.
//
// Invariants (ABI rev 5, owner portable-startup amendment 2026-10-26):
// A0  Establish identity before per-app state. Only an absent sidecar in a
//     non-CM role permits the portable default. An existing invalid/unreadable
//     sidecar is fatal in every role; APP_NAME never falls back to "RustDesk".
// A1  `appid` is the canonical upper-case alphanumeric installation id
//     written by the owning C-Monitor; no normalisation happens here.
// A6  APP_NAME is applied after the stock custom-client load and is locked
//     afterwards; later custom-client loads must not change it.
//
// Startup order (see `core_main`):
//   phase 1  `init_phase1()`      -> sidecar or portable default, store identity
//   stock    `load_custom_client()`
//   phase 2  `apply_app_name()`   -> authoritative APP_NAME
//
// Format: UTF-8 JSON (`serde_json`, already a dependency). Required keys
// `version` and `appid`; unknown additive keys are ignored so the file can
// grow without a breaking change, breaking changes bump `version`.
//
// Upgrade note:
// Re-verify that nothing between process entry and `apply_app_name()`
// touches `hbb_common::config` paths, IPC names or logging.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Sidecar file name, always next to the executable.
pub const SIDECAR_FILE_NAME: &str = "cmeasyrustcnf.json";

/// Supported sidecar schema version.
const SIDECAR_VERSION: u32 = 1;

/// APP_NAME of the primary installation (appid == "").
const APP_NAME_BASE: &str = "CMEasyRust";

/// Maximum accepted appid length (ABI §2.2; to be confirmed against the
/// real `InstalationAppID` length before release - never truncate).
const APPID_MAX_LEN: usize = 64;

/// Wire form of the sidecar. Unknown fields are ignored on purpose.
#[derive(Deserialize)]
struct DeploymentConfig {
    version: u32,
    appid: String,
}

/// Immutable per-process deployment identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Canonical sidecar appid ("" = primary or the standalone portable default).
    pub appid: String,
    /// InstanceKey := appid (ABI §3).
    pub instance_key: String,
    /// "CMEasyRust" or "CMEasyRust_<appid>" (ABI §4).
    pub app_name: String,
    /// Whether this identity came from a file that helper processes must copy.
    /// False only for the standalone portable default, never for a CM role.
    from_sidecar: bool,
}

static IDENTITY: OnceLock<Identity> = OnceLock::new();

/// Error raised while reading or validating the sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarError {
    NoExePath(String),
    Missing(PathBuf),
    Unreadable(PathBuf, String),
    Malformed(String),
    UnsupportedVersion(u32),
    InvalidAppId(String),
}

impl std::fmt::Display for SidecarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SidecarError::NoExePath(e) => write!(f, "cannot resolve executable path: {}", e),
            SidecarError::Missing(p) => write!(f, "sidecar not found: {}", p.display()),
            SidecarError::Unreadable(p, e) => {
                write!(f, "sidecar not readable: {}: {}", p.display(), e)
            }
            SidecarError::Malformed(e) => write!(f, "sidecar not valid JSON: {}", e),
            SidecarError::UnsupportedVersion(v) => {
                write!(f, "sidecar version not supported: {}", v)
            }
            SidecarError::InvalidAppId(v) => write!(
                f,
                "sidecar appid invalid (expected ^[A-Z0-9_]{{0,{}}}$): {:?}",
                APPID_MAX_LEN, v
            ),
        }
    }
}

/// Path of the sidecar for the executable in `exe_dir`.
#[inline]
pub fn sidecar_path_in(exe_dir: &Path) -> PathBuf {
    exe_dir.join(SIDECAR_FILE_NAME)
}

/// Returns true once phase 1 succeeded in this process.
#[inline]
pub fn identity_initialized() -> bool {
    IDENTITY.get().is_some()
}

/// True only when startup loaded a sidecar (not a portable default identity).
#[inline]
pub fn sidecar_loaded() -> bool {
    IDENTITY.get().is_some_and(|i| i.from_sidecar)
}

/// The process identity; `None` before phase 1.
#[inline]
pub fn identity() -> Option<&'static Identity> {
    IDENTITY.get()
}

/// Authoritative APP_NAME from the sidecar or portable default after phase 1.
///
/// Used by the APP_NAME write guard in `read_custom_client()`.
#[inline]
pub fn locked_app_name() -> Option<&'static str> {
    IDENTITY.get().map(|i| i.app_name.as_str())
}

/// InstanceKey for CM object / pipe names; `None` before phase 1.
#[inline]
pub fn instance_key() -> Option<&'static str> {
    IDENTITY.get().map(|i| i.instance_key.as_str())
}

/// Canonical appid validation (ABI §2.2): `^[A-Z0-9_]{0,64}$`.
///
/// Lower-case letters are rejected on purpose: canonicalisation is done by
/// C-Monitor when it writes the sidecar, never at runtime.
pub fn is_valid_appid(appid: &str) -> bool {
    appid.len() <= APPID_MAX_LEN
        && appid
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// APP_NAME mapping (ABI §4).
pub fn app_name_for(appid: &str) -> String {
    if appid.is_empty() {
        APP_NAME_BASE.to_owned()
    } else {
        format!("{}_{}", APP_NAME_BASE, appid)
    }
}

/// Builds the identity from a validated appid.
fn identity_for(appid: &str) -> Identity {
    Identity {
        appid: appid.to_owned(),
        instance_key: appid.to_owned(),
        app_name: app_name_for(appid),
        from_sidecar: true,
    }
}

/// Only managed roots / children require a file. Match the stock dispatch
/// after its four stripped flags, without changing the frozen network-runtime
/// classifier or treating a password / URI value as a CM role. Full argv here.
pub fn sidecar_required_for_args(args: &[String]) -> bool {
    let mut role_args = args.iter().skip(1).filter(|a| {
        !matches!(
            a.as_str(),
            "--elevate" | "--run-as-system" | "--quick_support" | "--no-server"
        )
    });
    match role_args.next().map(String::as_str) {
        Some(super::bootstrap::CmRole::ARG_SERVICE)
        | Some(super::bootstrap::CmRole::ARG_SERVER) => true,
        Some("--server") => role_args.any(|a| a == super::ARG_CM_CHILD),
        _ => false,
    }
}

/// Parses and validates sidecar bytes (UTF-8 JSON, optional BOM tolerated;
/// the writer never emits one). Returns the canonical appid.
pub fn parse_sidecar(bytes: &[u8]) -> Result<String, SidecarError> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let cfg: DeploymentConfig =
        serde_json::from_slice(bytes).map_err(|e| SidecarError::Malformed(e.to_string()))?;
    if cfg.version != SIDECAR_VERSION {
        return Err(SidecarError::UnsupportedVersion(cfg.version));
    }
    if !is_valid_appid(&cfg.appid) {
        return Err(SidecarError::InvalidAppId(cfg.appid));
    }
    Ok(cfg.appid)
}

/// Reads and validates the sidecar located next to `exe`.
pub fn load_sidecar_for_exe(exe: &Path) -> Result<Identity, SidecarError> {
    let dir = exe
        .parent()
        .ok_or_else(|| SidecarError::NoExePath(exe.display().to_string()))?;
    let path = sidecar_path_in(dir);
    // Do not turn access errors, directories or dangling links into an absent
    // optional file. A file disappearing after this check also stays an error.
    std::fs::symlink_metadata(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SidecarError::Missing(path.clone())
        } else {
            SidecarError::Unreadable(path.clone(), e.to_string())
        }
    })?;
    let metadata = std::fs::metadata(&path)
        .map_err(|e| SidecarError::Unreadable(path.clone(), e.to_string()))?;
    if !metadata.is_file() {
        return Err(SidecarError::Unreadable(
            path,
            "sidecar is not a regular file".to_owned(),
        ));
    }
    let bytes =
        std::fs::read(&path).map_err(|e| SidecarError::Unreadable(path.clone(), e.to_string()))?;
    let appid = parse_sidecar(&bytes)?;
    Ok(identity_for(&appid))
}

/// Startup policy around the strict reader. An absent optional file gives the
/// same APP_NAME as a primary installation, but is not a file-backed identity.
pub fn load_startup_identity_for_exe(
    exe: &Path,
    args: &[String],
) -> Result<Identity, SidecarError> {
    match load_sidecar_for_exe(exe) {
        Err(SidecarError::Missing(_)) if !sidecar_required_for_args(args) => Ok(Identity {
            from_sidecar: false,
            ..identity_for("")
        }),
        result => result,
    }
}

/// Phase 1: load the sidecar or the permitted standalone portable default and
/// store identity before per-app state. Idempotent after the first success.
///
/// On error the caller must terminate the process (invariant A8); this
/// function itself has no side effects beyond the identity cell.
pub fn init_phase1() -> Result<&'static Identity, SidecarError> {
    if let Some(id) = IDENTITY.get() {
        return Ok(id);
    }
    let exe = std::env::current_exe().map_err(|e| SidecarError::NoExePath(e.to_string()))?;
    let args = std::env::args().collect::<Vec<_>>();
    let identity = load_startup_identity_for_exe(&exe, &args)?;
    // Start-up invokes phase 1 synchronously before any worker activity.
    // Should another caller race here, the first stored identity wins.
    Ok(IDENTITY.get_or_init(|| identity))
}

/// Phase 2: apply the authoritative APP_NAME. Call after the stock
/// `load_custom_client()`; later writes are rejected by the guard in
/// `read_custom_client()` via `locked_app_name()`.
///
/// Calling this without a successful phase 1 is a programming error in the
/// start-up sequence and is treated as fatal (invariant A8): the process
/// must never continue with the stock or a custom-client APP_NAME.
pub fn apply_app_name() {
    let Some(id) = IDENTITY.get() else {
        eprintln!("CMEasyRust: fatal: APP_NAME apply requested before deployment identity init");
        std::process::exit(2);
    };
    *hbb_common::config::APP_NAME.write().unwrap() = id.app_name.clone();
}

#[cfg(test)]
mod tests {
    use super::*;

    // ID-J1
    #[test]
    fn primary_installation() {
        assert_eq!(
            parse_sidecar(br#"{"version":1,"appid":""}"#),
            Ok(String::new())
        );
        let id = identity_for("");
        assert_eq!(id.instance_key, "");
        assert_eq!(id.app_name, "CMEasyRust");
    }

    // ID-J2
    #[test]
    fn secondary_installation() {
        assert_eq!(
            parse_sidecar(
                b"{\r\n  \"version\": 1,\r\n  \"appid\": \"CUSTOMERMONITOR200_X\"\r\n}\r\n"
            ),
            Ok("CUSTOMERMONITOR200_X".into())
        );
        assert_eq!(app_name_for("ABC_1"), "CMEasyRust_ABC_1");
    }

    // ID-J3
    #[test]
    fn malformed_json_is_fatal() {
        for t in [
            &b""[..],
            b"{",
            b"version: 1",
            b"{\"version\":1,\"appid\":\"\"} x",
            b"[]",
        ] {
            assert!(
                matches!(parse_sidecar(t), Err(SidecarError::Malformed(_))),
                "{:?}",
                t
            );
        }
    }

    // ID-J4 / ID-J5
    #[test]
    fn missing_required_fields_are_fatal() {
        assert!(matches!(
            parse_sidecar(br#"{"appid":"X"}"#),
            Err(SidecarError::Malformed(_))
        ));
        assert!(matches!(
            parse_sidecar(br#"{"version":1}"#),
            Err(SidecarError::Malformed(_))
        ));
        // wrong JSON types are structural errors too
        assert!(matches!(
            parse_sidecar(br#"{"version":"1","appid":""}"#),
            Err(SidecarError::Malformed(_))
        ));
        assert!(matches!(
            parse_sidecar(br#"{"version":1,"appid":null}"#),
            Err(SidecarError::Malformed(_))
        ));
    }

    // ID-J6
    #[test]
    fn unsupported_version_is_fatal() {
        assert_eq!(
            parse_sidecar(br#"{"version":2,"appid":""}"#),
            Err(SidecarError::UnsupportedVersion(2))
        );
        assert_eq!(
            parse_sidecar(br#"{"version":0,"appid":""}"#),
            Err(SidecarError::UnsupportedVersion(0))
        );
    }

    // ID-J7
    #[test]
    fn invalid_appid_is_fatal() {
        for a in ["abc", "A-B", "A B", "\u{c1}", "A.B"] {
            let t = format!(r#"{{"version":1,"appid":"{}"}}"#, a);
            assert!(
                matches!(
                    parse_sidecar(t.as_bytes()),
                    Err(SidecarError::InvalidAppId(_))
                ),
                "{:?}",
                a
            );
        }
        let long = "A".repeat(APPID_MAX_LEN + 1);
        let t = format!(r#"{{"version":1,"appid":"{}"}}"#, long);
        assert!(matches!(
            parse_sidecar(t.as_bytes()),
            Err(SidecarError::InvalidAppId(_))
        ));
        let ok = "A".repeat(APPID_MAX_LEN);
        let t = format!(r#"{{"version":1,"appid":"{}"}}"#, ok);
        assert_eq!(parse_sidecar(t.as_bytes()), Ok(ok));
    }

    // ID-J8
    #[test]
    fn additive_unknown_fields_are_ignored() {
        assert_eq!(
            parse_sidecar(br#"{"version":1,"appid":"X","future":{"a":1},"note":"n"}"#),
            Ok("X".into())
        );
    }

    // ID-J9
    #[test]
    fn utf8_input_with_optional_bom() {
        assert_eq!(
            parse_sidecar(b"\xEF\xBB\xBF{\"version\":1,\"appid\":\"X\"}"),
            Ok("X".into())
        );
        // non-ASCII in an ignored field is fine; non-ASCII in appid is not
        assert_eq!(
            parse_sidecar("{\"version\":1,\"appid\":\"X\",\"desc\":\"ľščť\"}".as_bytes()),
            Ok("X".into())
        );
        assert!(matches!(
            parse_sidecar("{\"version\":1,\"appid\":\"ľ\"}".as_bytes()),
            Err(SidecarError::InvalidAppId(_))
        ));
    }

    #[test]
    fn sidecar_path_is_next_to_exe() {
        assert_eq!(
            sidecar_path_in(Path::new("C:\\CMonitor\\CMEasyRust\\flutter"))
                .file_name()
                .unwrap(),
            SIDECAR_FILE_NAME
        );
    }

    #[test]
    fn missing_sidecar_is_an_error() {
        let dir = std::env::temp_dir().join(format!("cmrd_identity_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("CMEasyRust.exe");
        assert!(matches!(
            load_sidecar_for_exe(&exe),
            Err(SidecarError::Missing(_))
        ));
        std::fs::write(sidecar_path_in(&dir), br#"{"version":1,"appid":"T"}"#).unwrap();
        assert_eq!(load_sidecar_for_exe(&exe).unwrap().app_name, "CMEasyRust_T");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn test_startup_dir(case: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cmrd-startup-{}-{}", std::process::id(), case));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn only_managed_roles_require_a_sidecar() {
        let args = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for a in [
            &["exe", "--cm-service"][..],
            &["exe", "--cm-server"][..],
            &["exe", "--server", "--cm-child"][..],
            &["exe", "--server", "--cm-session=180,40,1,0", "--cm-child"][..],
            &["exe", "--elevate", "--cm-service"][..],
            &["exe", "--run-as-system", "--cm-server"][..],
            &[
                "exe",
                "--quick_support",
                "--no-server",
                "--server",
                "--cm-child",
            ][..],
        ] {
            assert!(sidecar_required_for_args(&args(a)), "{:?}", a);
        }
        for a in [
            &[][..],
            &["exe"][..],
            &["exe", "--noinstall"][..],
            &["exe", "--connect", "1"][..],
            &["exe", "--connect", "1", "--password", "--cm-service"][..],
            &["exe", "rustdesk://1?password=--cm-server"][..],
            &["exe", "cmeasyrust://1"][..],
            &["exe", "--server"][..],
            &["exe", "--service"][..],
            &["exe", "--portable-service"][..],
            &["exe", "--elevate"][..],
            &["exe", "--run-as-system"][..],
            &["exe", "--cm"][..],
            &["exe", "--password", "--cm-service"][..],
            &["exe", "--cm-child"][..],
        ] {
            assert!(!sidecar_required_for_args(&args(a)), "{:?}", a);
        }
    }

    #[test]
    fn missing_optional_sidecar_uses_cm_portable_namespace() {
        let dir = test_startup_dir("optional");
        let exe = dir.join("CMEasyRust.exe");
        for role in [
            None,
            Some("--noinstall"),
            Some("rustdesk://1"),
            Some("--server"),
        ] {
            let mut args = vec!["exe".to_owned()];
            if let Some(role) = role {
                args.push(role.to_owned());
            }
            let id = load_startup_identity_for_exe(&exe, &args).unwrap();
            assert_eq!(id.app_name, "CMEasyRust");
            assert_eq!(id.instance_key, "");
            assert!(!id.from_sidecar);
        }
        assert!(!sidecar_path_in(&dir).exists()); // no file is generated as a fallback
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_managed_sidecar_is_still_fatal() {
        let dir = test_startup_dir("required");
        let exe = dir.join("CMEasyRust.exe");
        for role in ["--cm-service", "--cm-server", "--server"] {
            let mut args = vec!["exe".to_owned(), role.to_owned()];
            if role == "--server" {
                args.push(super::super::ARG_CM_CHILD.to_owned());
            }
            assert!(matches!(
                load_startup_identity_for_exe(&exe, &args),
                Err(SidecarError::Missing(_))
            ));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn existing_sidecar_is_used_in_portable_and_managed_roles() {
        let dir = test_startup_dir("present");
        let exe = dir.join("CMEasyRust.exe");
        for (appid, app_name) in [("", "CMEasyRust"), ("ABC_2", "CMEasyRust_ABC_2")] {
            let json = format!(r#"{{"version":1,"appid":"{}"}}"#, appid);
            std::fs::write(sidecar_path_in(&dir), json).unwrap();
            for role in [
                None,
                Some("rustdesk://1"),
                Some("--cm-service"),
                Some("--cm-server"),
            ] {
                let mut args = vec!["exe".to_owned()];
                if let Some(role) = role {
                    args.push(role.to_owned());
                }
                let id = load_startup_identity_for_exe(&exe, &args).unwrap();
                assert_eq!(id.app_name, app_name);
                assert_eq!(id.instance_key, appid);
                assert!(id.from_sidecar); // also for the primary empty AppID
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_or_non_file_sidecar_never_becomes_portable_default() {
        let dir = test_startup_dir("invalid");
        let exe = dir.join("CMEasyRust.exe");
        let path = sidecar_path_in(&dir);
        let args = vec!["exe".to_owned()];
        for bytes in [
            &b"{"[..],
            &br#"{"version":2,"appid":""}"#[..],
            &br#"{"version":1,"appid":"bad-id"}"#[..],
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(load_startup_identity_for_exe(&exe, &args).is_err());
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            load_startup_identity_for_exe(&exe, &args),
            Err(SidecarError::Unreadable(_, _))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dangling_sidecar_link_is_not_an_absent_optional_file() {
        let dir = test_startup_dir("dangling");
        let exe = dir.join("CMEasyRust.exe");
        std::os::unix::fs::symlink(dir.join("missing-target"), sidecar_path_in(&dir)).unwrap();
        assert!(matches!(
            load_startup_identity_for_exe(&exe, &["exe".to_owned()]),
            Err(SidecarError::Unreadable(_, _))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
