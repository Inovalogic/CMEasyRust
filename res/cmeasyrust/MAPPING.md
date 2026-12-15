# CMEasyRust application icon – sources and mapping

Sources of truth (artwork as supplied by the graphics delivery, not modified here):

- `cm-easyrust-icon.svg` – full artwork, 512×512 viewBox, transparent background, fill
  `#3381A8`, no fonts or external images. Used for 32 px and up, the GUI logo and the
  master raster.
- `cm-easyrust-icon-small.svg` – optical variant for small sizes, 16×16 viewBox, same
  colour: 2 px ring segments with the original diagonal breaks, simplified and thickened
  inner "C", 1.5 px radial clearance, 1 px safe area. Used for 16, 20, 24 px and the
  tray bitmap (at 16 px the full artwork's inner "C" merges with the ring).

Every raster is rendered from a vector with 4× supersampling and a Lanczos downscale
(`make-resources.py`, same method as the supplied `generate-icons.py`), so pixels are
reproducible. Frame plan (graphics delivery v2, `README.md`):

| Size (px) | Vector | Encoding in ICO |
|---|---|---|
| 16, 20, 24 | small | 32-bit DIB + AND mask |
| 32, 40, 48, 64, 96, 128 | full | 32-bit DIB + AND mask |
| 256 | full | PNG |

Committed outputs (Windows Sciter32 and Flutter64 builds; file names and resource IDs
of the RustDesk originals they replace):

| Resource (repository path) | Replaces | Layout | Used by |
|---|---|---|---|
| `res/icon.ico` | RustDesk application icon (was 5 DIB frames 16–128) | 10 frames per the plan above (= `cm-easyrust.ico` of the delivery) | `build.rs` winres (Sciter EXE, Explorer / taskbar / Alt-Tab), `libs/portable/build.rs`, `res/msi/preprocess.py` |
| `flutter/windows/runner/resources/app_icon.ico` | RustDesk Flutter runner icon (was 1 PNG frame 48) | same 10 frames, byte-identical to `res/icon.ico` | `flutter/windows/runner/Runner.rc` `IDI_APP_ICON` (Flutter EXE icon and window class icon) |
| `res/tray-icon.ico` | RustDesk tray icon | 1 × 32-bit DIB frame 32, from the small vector (= `cm-easyrust-tray.ico`) | `src/tray.rs` `include_bytes!` – tray of both Windows builds; the loader takes the largest frame and Windows scales it to the tray size, which is why this stays a single frame and is not the 10-frame application icon |
| `flutter/assets/icon.svg` | RustDesk logo in the Flutter GUI | copy of `cm-easyrust-icon.svg` | `flutter/lib/common.dart` `loadIcon()` – tab bar (16 px), connection manager window (30 px) |
| `src/ui.rs` `get_icon()`, non-macOS branch | RustDesk logo embedded as a base64 PNG | 128×128 PNG data URL from the full vector (string literal only) | Sciter window icon (`view.windowIcon`), custom header icon, chat window – main, connection manager and remote windows |
| `res/icon.png` | RustDesk master raster | 1024×1024 RGBA PNG from the full vector | `flutter/pubspec.yaml` `flutter_icons.image_path` (flutter_launcher_icons, run manually, not in CI), `res/gen_icon.sh` |

Byte provenance and how to verify: DIB frames, the AND masks and the SVG copy are
byte-identical wherever they are generated. PNG-compressed data (the 256 px ICO frame,
`res/icon.png`, the `src/ui.rs` literal) is pixel-identical everywhere but its bytes
depend on the zlib build inside Pillow. The committed ICO files are the bytes of the
graphics delivery v2 (`cm-easyrust.ico` SHA-256 `41b0f869…`, `cm-easyrust-tray.ico`
`45bfd82e…`, produced with Pillow 12.3.0 on Windows); `res/icon.png` and the `ui.rs`
literal are the Pillow 13.0.0 bytes from the first integration. When comparing a
regenerated file with a committed one, compare decoded pixels (`verify-icons.py` does
this for the delivery layout), not file hashes.

Not replaced (outside the Windows builds, or not the product logo):

- `src/ui.rs` `get_icon()` macOS branch, `res/mac-icon.png`, `res/mac-tray-*.png`,
  `flutter/macos/Runner/AppIcon.icns` – macOS.
- `res/32x32.png`, `res/64x64.png`, `res/128x128.png`, `res/128x128@2x.png`,
  `res/scalable.svg` – Linux packaging (`Cargo.toml` `[package.metadata.bundle]`,
  deb / rpm / PKGBUILD / AppImage).
- `flutter/android/**/mipmap-*/ic_stat_logo.png`, `flutter/ios/**/AppIcon.appiconset`,
  `res/fdroid` – Android and iOS.
- `res/logo.svg`, `res/logo-header.svg`, `res/rustdesk-banner.svg`, `res/design.svg` –
  upstream documentation and design sources, not built into the program.
- Base64 PNGs in `src/ui/common.css` and `src/ui/cm.css` – functional icons (close,
  restore, keyboard, clipboard, audio, restart, camera, block), unchanged.
- `flutter/assets/logo.png` / `logo_light.png` / `logo_dark.png` – optional upstream
  branding slot on the home page; not present and not added.
- `data\flutter_assets\assets\icon.ico` – upstream custom-client override read by
  `flutter/windows/runner/win32_window.cpp` and `src/platform/windows.rs`; not used.

Regenerating:

    python res/cmeasyrust/make-resources.py      # from the repository root

writes the six outputs above and prints the base64 data URL for `src/ui.rs`.
`generate-icons.py` and `verify-icons.py` (as supplied) write `cm-easyrust.ico`,
`cm-easyrust-tray.ico`, a `png/` set, `contact-sheet.png` and `verification.md` next to
themselves; all of these are ignored by git here (`.gitignore`) because they duplicate
the committed outputs. Note that the upstream top-level `.gitignore` ignores `*png` and
`*svg` globally, so a new vector or raster file has to be staged with `git add -f`
(modified tracked files are unaffected).
