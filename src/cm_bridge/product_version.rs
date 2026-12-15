//! CM product version (owner 2026-12-13).
//!
//! `res/cmeasyrust/version.txt` is the single source of the version CMEasyRust
//! is distributed under: the upstream RustDesk version followed by 1000 + the
//! CM revision on that release, so `Ver1_4_9__006` is `1.4.9.1006` and the
//! first revision on 1.5.4 is `1.5.4.1001`. The offset keeps the CM revisions
//! apart from the build numbers the upstream Flutter runner has carried in
//! that place so far; it reserves nothing and does not replace the signature
//! check. The version names the product only. The version of the program
//! itself (`crate::VERSION`: protocol, update check, everything a peer sees)
//! stays the upstream one.
//!
//! In the version resource of both executables it is the file version, as
//! numbers and as text. It is not their product version: that stays what
//! each build has always written (the Flutter build name and number, the
//! Cargo package version), because the Flutter side reads it back at run
//! time. Comments name the upstream release, see `comments`.
//!
//! The text is read at compile time, and a text that is not a canonical CM
//! version of this upstream release stops the build. It is read by:
//!   - this module, for the About dialogs (`about.rs`, `main_get_common`);
//!   - `build.rs`, which includes this file by path, for the version resource
//!     of the Sciter executable;
//!   - `res/cmeasyrust/product_version.cmake`, for the version resource of
//!     the Flutter runner;
//!   - `res/cmeasyrust/check-version.py`, for the release checks in CI.
//! The three readers of the text accept the same grammar: four decimal parts
//! 0..65535 without leading zeros, joined by dots, with at most one LF or
//! CRLF at the end and nothing else. The fourth part is above 1000.

const SOURCE: &str = include_str!("../../res/cmeasyrust/version.txt");

/// The fourth part of the version is this offset plus the CM revision;
/// revisions start at 1.
pub const REVISION_OFFSET: u16 = 1000;

/// Upstream major, minor and patch, then 1000 + the CM revision. The product
/// version of another upstream release stops the build as well.
pub const PARTS: [u16; 4] = match parse(SOURCE.as_bytes()) {
    Ok(parts) => {
        if parts[0] as u32 != number(env!("CARGO_PKG_VERSION_MAJOR"))
            || parts[1] as u32 != number(env!("CARGO_PKG_VERSION_MINOR"))
            || parts[2] as u32 != number(env!("CARGO_PKG_VERSION_PATCH"))
        {
            panic!("res/cmeasyrust/version.txt: the first three parts are not the upstream version of Cargo.toml");
        }
        if parts[3] <= REVISION_OFFSET {
            panic!("res/cmeasyrust/version.txt: the fourth part is 1000 + the CM revision, which starts at 1");
        }
        parts
    }
    Err(reason) => panic!("{}", reason),
};

/// The version as text, e.g. `1.4.9.1006`.
pub const TEXT: &str = match std::str::from_utf8(without_eol(SOURCE.as_bytes())) {
    Ok(text) => text,
    Err(_) => panic!("res/cmeasyrust/version.txt: not a version"),
};

/// `PARTS` as the 64-bit FILEVERSION of a Windows version resource.
pub const WINDOWS: u64 = ((PARTS[0] as u64) << 48)
    | ((PARTS[1] as u64) << 32)
    | ((PARTS[2] as u64) << 16)
    | PARTS[3] as u64;

/// The four parts of a version text, or why the text is not one.
pub const fn parse(text: &[u8]) -> Result<[u16; 4], &'static str> {
    let text = without_eol(text);
    let mut parts = [0u16; 4];
    let mut part = 0;
    let mut digits = 0;
    let mut value: u32 = 0;
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        if c == b'.' {
            if digits == 0 {
                return Err("res/cmeasyrust/version.txt: a part of the version is empty");
            }
            if part == 3 {
                return Err("res/cmeasyrust/version.txt: more than four parts");
            }
            parts[part] = value as u16;
            part += 1;
            digits = 0;
            value = 0;
        } else if c >= b'0' && c <= b'9' {
            if digits > 0 && value == 0 {
                return Err("res/cmeasyrust/version.txt: a part has a leading zero");
            }
            value = value * 10 + (c - b'0') as u32;
            if value > u16::MAX as u32 {
                return Err("res/cmeasyrust/version.txt: a part is above 65535");
            }
            digits += 1;
        } else {
            return Err("res/cmeasyrust/version.txt: only digits and dots make a version");
        }
        i += 1;
    }
    if digits == 0 {
        return Err("res/cmeasyrust/version.txt: a part of the version is empty");
    }
    if part != 3 {
        return Err("res/cmeasyrust/version.txt: fewer than four parts");
    }
    parts[part] = value as u16;
    Ok(parts)
}

/// The text without the one line end a text file may carry.
const fn without_eol(text: &[u8]) -> &[u8] {
    match text {
        [rest @ .., b'\r', b'\n'] => rest,
        [rest @ .., b'\n'] => rest,
        _ => text,
    }
}

/// A decimal number of the Cargo package version; anything else never
/// equals a part.
const fn number(text: &str) -> u32 {
    let text = text.as_bytes();
    if text.is_empty() || text.len() > 9 {
        return u32::MAX;
    }
    let mut value: u32 = 0;
    let mut i = 0;
    while i < text.len() {
        if text[i] < b'0' || text[i] > b'9' {
            return u32::MAX;
        }
        value = value * 10 + (text[i] - b'0') as u32;
        i += 1;
    }
    value
}

/// Version and build number of the upstream release in the text of
/// `flutter/pubspec.yaml`: its one top-level line `version: X.Y.Z+N`, with
/// numbers written as the parts of the product version are. Any other shape
/// of that line is refused, to be dealt with here on purpose.
pub fn upstream(pubspec: &str) -> Result<(&str, &str), &'static str> {
    const SHAPE: &str = "flutter/pubspec.yaml: the version line is not `version: X.Y.Z+N`";
    let mut found = None;
    for line in pubspec.split('\n') {
        if let Some(rest) = line.strip_prefix("version:") {
            if found.is_some() {
                return Err("flutter/pubspec.yaml: more than one version line");
            }
            found = Some(rest);
        }
    }
    let rest = match found {
        Some(rest) => rest.strip_suffix('\r').unwrap_or(rest),
        None => return Err("flutter/pubspec.yaml: no version line"),
    };
    let blank = |c: char| c == ' ' || c == '\t';
    if !rest.starts_with(blank) {
        return Err(SHAPE);
    }
    let (version, build) = match rest.trim_matches(blank).split_once('+') {
        Some(pair) => pair,
        None => return Err(SHAPE),
    };
    let mut numbers = 0;
    for part in version.split('.') {
        if !canonical(part) {
            return Err(SHAPE);
        }
        numbers += 1;
    }
    if numbers != 3 || !canonical(build) {
        return Err(SHAPE);
    }
    Ok((version, build))
}

/// What the Comments of both version resources say about the origin: the
/// upstream release and the build number of its Flutter runner, as
/// `flutter/pubspec.yaml` states them, so a rebase or a new upstream build
/// number shows without an edit. The Sciter executable says the same; it
/// names the common upstream base, not a Flutter build of its own. A
/// release other than the one of the package is refused.
pub fn comments(pubspec: &str) -> Result<String, &'static str> {
    let (version, build) = upstream(pubspec)?;
    if version != env!("CARGO_PKG_VERSION") {
        return Err("flutter/pubspec.yaml: the version is not the upstream version of Cargo.toml");
    }
    Ok(format!(
        "Based on RustDesk {} (upstream Flutter build {})",
        version, build
    ))
}

/// A decimal number 0..65535 without a leading zero.
fn canonical(text: &str) -> bool {
    number(text) <= u16::MAX as u32 && (text.len() == 1 || !text.starts_with('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // PV-1: the version of this tree is canonical, belongs to the upstream
    // release and carries a CM revision above the offset
    #[test]
    fn version_of_this_tree() {
        assert_eq!(
            TEXT,
            format!("{}.{}.{}.{}", PARTS[0], PARTS[1], PARTS[2], PARTS[3])
        );
        assert!(PARTS[3] > REVISION_OFFSET);
        assert_eq!(
            format!("{}.{}.{}", PARTS[0], PARTS[1], PARTS[2]),
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            WINDOWS,
            PARTS
                .iter()
                .fold(0u64, |packed, part| (packed << 16) | *part as u64)
        );
    }

    // PV-2: four canonical parts 0..65535, one optional line end (the
    // grammar alone; the offset of the revision is a rule of PARTS)
    #[test]
    fn accepted_texts() {
        assert_eq!(parse(b"1.4.9.1006"), Ok([1, 4, 9, 1006]));
        assert_eq!(parse(b"1.4.9.1006\n"), Ok([1, 4, 9, 1006]));
        assert_eq!(parse(b"1.4.9.1006\r\n"), Ok([1, 4, 9, 1006]));
        assert_eq!(parse(b"1.5.4.1001"), Ok([1, 5, 4, 1001]));
        assert_eq!(parse(b"1.4.9.65535"), Ok([1, 4, 9, 65535]));
        assert_eq!(parse(b"0.0.0.0"), Ok([0, 0, 0, 0]));
        assert_eq!(
            parse(b"65535.65535.65535.65535"),
            Ok([65535, 65535, 65535, 65535])
        );
    }

    // PV-3: everything else is refused, nothing falls back to a default
    #[test]
    fn refused_texts() {
        for text in [
            &b""[..],
            b"\n",
            b"1.4.9",
            b"1.4.9.",
            b"1.4.9.1006.1",
            b"1.4..1006",
            b".4.9.1006",
            b"1.4.9.+1006",
            b"1.4.9.-1006",
            b"+1.4.9.1006",
            b"1.4.9.1006a",
            b"v1.4.9.1006",
            b"1.4.9.01006",
            b"01.4.9.1006",
            b"1.4.9.00",
            b"1.4.9.65536",
            b"1.4.9.99999999999999999999",
            b"1.4.9.1006 ",
            b" 1.4.9.1006",
            b"1.4. 9.1006",
            b"1,4,9,1006",
            b"1.4.9.1006\n\n",
            b"1.4.9.1006\r",
            b"1.4.9.1006\n\r",
            b"\n1.4.9.1006",
            b"\xEF\xBB\xBF1.4.9.1006",
            b"1.4.9.1006\0",
            b"1.4.9+67",
        ] {
            assert!(parse(text).is_err(), "{:?}", text);
        }
    }

    // PV-4: only a plain decimal number of the package version can equal a part
    #[test]
    fn package_version_numbers() {
        assert_eq!(number("1"), 1);
        assert_eq!(number("0"), 0);
        assert_eq!(number("65535"), 65535);
        assert_eq!(number(""), u32::MAX);
        assert_eq!(number("9-rc"), u32::MAX);
        assert_eq!(number("1234567890"), u32::MAX);
    }

    // PV-5: the upstream release is the one top-level version line of
    // pubspec.yaml, in the shape upstream writes it; LF or CRLF
    #[test]
    fn upstream_release_lines() {
        assert_eq!(upstream("version: 1.4.9+67"), Ok(("1.4.9", "67")));
        assert_eq!(
            upstream("name: x\nversion: 1.4.9+67\n"),
            Ok(("1.4.9", "67"))
        );
        assert_eq!(
            upstream("name: x\r\nversion: 1.5.4+72\r\n"),
            Ok(("1.5.4", "72"))
        );
        assert_eq!(upstream("version:\t1.4.9+67 \t\n"), Ok(("1.4.9", "67")));
        assert_eq!(upstream("version: 0.0.0+0\n"), Ok(("0.0.0", "0")));
        assert_eq!(upstream("version: 1.4.9+65535\n"), Ok(("1.4.9", "65535")));
        // an indented line belongs to another key, a comment is no line
        assert_eq!(
            upstream("# version: 9.9.9+9\ndeps:\n  version: 8.8.8+8\nversion: 1.4.9+67\n"),
            Ok(("1.4.9", "67"))
        );
        for text in [
            "",
            "name: x\n",
            "version:\n",
            "version:1.4.9+67\n",
            "version: 1.4.9\n",
            "version: 1.4.9+\n",
            "version: 1.4+67\n",
            "version: 1.4.9.1+67\n",
            "version: 1.4.9+67+1\n",
            "version: 1.4.9-1+67\n",
            "version: 1.4.9+67 # build\n",
            "version: \"1.4.9+67\"\n",
            "version: 01.4.9+67\n",
            "version: 1.4.9+067\n",
            "version: 1.4.9+65536\n",
            "version: 65536.4.9+67\n",
            "version: 1.4.9+67\r\r\n",
            "version: 1.4.9+67\nversion: 1.4.9+67\n",
            "version: 1.4.9+67\nversion: 1.5.0+68\n",
            " version: 1.4.9+67\n",
            "Version: 1.4.9+67\n",
        ] {
            assert!(upstream(text).is_err(), "{:?}", text);
        }
    }

    // PV-6: Comments name the upstream release of the package and the build
    // number of pubspec.yaml; another release is refused
    #[test]
    fn comments_text() {
        let package = env!("CARGO_PKG_VERSION");
        assert_eq!(
            comments(&format!("version: {}+67\n", package)),
            Ok(format!(
                "Based on RustDesk {} (upstream Flutter build 67)",
                package
            ))
        );
        assert_eq!(
            comments(&format!("version: {}+68\r\n", package)),
            Ok(format!(
                "Based on RustDesk {} (upstream Flutter build 68)",
                package
            ))
        );
        assert!(comments("version: 0.0.1+67\n").is_err());
        assert!(comments("name: x\n").is_err());
    }

    // PV-7: pubspec.yaml of this tree is understood and is the release of
    // the package
    #[test]
    fn comments_of_this_tree() {
        let text = comments(include_str!("../../flutter/pubspec.yaml")).unwrap();
        assert!(text.starts_with(&format!(
            "Based on RustDesk {} (upstream Flutter build ",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(text.ends_with(')'));
    }
}
