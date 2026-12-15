//! Product identity shown in the About dialogs (owner 2026-12-12).
//!
//! The Sciter About reads these through the `get_cm_product` handler
//! method; the Flutter About has its own copy of the fixed texts in
//! `flutter/lib/consts.dart` (`kCmProduct*`), because the Dart side cannot
//! read a Rust constant without a new FFI binding. Keep the two in step.
//! The product version is not a fixed text: both read `product_version`,
//! the Flutter About through the stock `main_get_common`. Nothing else in
//! the program depends on these texts.

use super::product_version;

/// The product name shown to people; the APP_NAME of a deployment carries
/// an installation suffix (`CMEasyRust_<appid>`) and is not for display.
pub const PRODUCT_NAME: &str = "CMEasyRust";

/// One link for the product, its licensing and the availability of the
/// source code. The page itself is pending the owner's approval.
pub const PRODUCT_URL: &str = "https://www.customermonitor.eu/cmeasyrust";

/// Where the product comes from. The version is the one of the package,
/// which stays the upstream version, so a rebase cannot leave an old number.
pub const BASED_ON: &str = concat!("Based on RustDesk ", env!("CARGO_PKG_VERSION"), ".");
/// `BASED_ON` as the Sciter About takes it. Sciter passes the whole content
/// of a message box through the stock translation, and that renames every
/// literal "RustDesk" to the application name of a custom client (`lang.rs`),
/// which made the product its own origin. With markup inside the name the
/// HTML of the message box shows the same text and is not that literal.
const BASED_ON_SCITER: &str = concat!(
    "Based on Rust<span>Desk</span> ",
    env!("CARGO_PKG_VERSION"),
    "."
);
pub const MODIFIED_FOR: &str = "Modified for Customer Monitor.";
/// Holder of the rights to the modifications (confirmed 2026-12-13); the
/// upstream copyright stays in its own box.
pub const COPYRIGHT: &str = "Modifications Copyright © 2026 Inova Logic, s.r.o.";
pub const LICENSE: &str = "Licensed under the GNU Affero General Public License v3.0.";
pub const WARRANTY: &str =
    "This software is provided without warranty. You may redistribute and modify it under the terms of the license.";
pub const LINK_TEXT: &str = "Website, licensing and source code";

/// Credit the free Sciter Engine license asks for, in its wording; the
/// Sciter build shows it in About (the Flutter build does not use Sciter).
pub const SCITER_NOTICE: &str =
    "This Application uses Sciter Engine (http://sciter.com/), copyright Terra Informatica Software, Inc.";

/// The text behind a key of the Sciter About, as HTML of its message box;
/// unknown key = empty.
pub fn value(key: &str) -> &'static str {
    match key {
        "name" => PRODUCT_NAME,
        "url" => PRODUCT_URL,
        "version" => product_version::TEXT,
        "based_on" => BASED_ON_SCITER,
        "modified_for" => MODIFIED_FOR,
        "copyright" => COPYRIGHT,
        "license" => LICENSE,
        "warranty" => WARRANTY,
        "link_text" => LINK_TEXT,
        "sciter_notice" => SCITER_NOTICE,
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: [&str; 10] = [
        "name",
        "url",
        "version",
        "based_on",
        "modified_for",
        "copyright",
        "license",
        "warranty",
        "link_text",
        "sciter_notice",
    ];

    // AB-1: every key the Sciter About asks for has a text; the link is https
    #[test]
    fn about_values() {
        for key in KEYS {
            assert!(!value(key).is_empty(), "{}", key);
        }
        assert_eq!(value("name"), "CMEasyRust");
        assert_eq!(value("version"), product_version::TEXT);
        assert!(value("url").starts_with("https://"));
        assert_eq!(value("no-such-key"), "");
    }

    // AB-2: the origin names the upstream product with the upstream version,
    // and the product version is a revision of that release
    #[test]
    fn origin_is_the_upstream_release() {
        let upstream = env!("CARGO_PKG_VERSION");
        assert_eq!(BASED_ON, format!("Based on RustDesk {}.", upstream));
        assert!(product_version::TEXT.starts_with(&format!("{}.", upstream)));
    }

    // AB-3: nothing the Sciter About shows carries the literal the stock
    // translation renames (lang.rs: `s.replace("RustDesk", &app_name)`), so
    // the origin reads as BASED_ON whatever the application name is; the
    // plain text is the regression this guards against
    #[test]
    fn sciter_about_keeps_the_upstream_name() {
        for key in KEYS {
            assert!(!value(key).contains("RustDesk"), "{}", key);
        }
        let shown = value("based_on")
            .replace("<span>", "")
            .replace("</span>", "");
        assert_eq!(shown, BASED_ON);
        for app_name in ["CMEasyRust", "CMEasyRust_ABC_1"] {
            let renamed = |text: &str| text.replace("RustDesk", app_name);
            assert_eq!(renamed(value("based_on")), value("based_on"));
            assert_ne!(renamed(BASED_ON), BASED_ON);
        }
    }
}
