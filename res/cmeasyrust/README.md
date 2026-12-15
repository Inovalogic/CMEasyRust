# CMEasyRust – application icons v2

13.12.2026

## Source artwork

- `cm-easyrust-icon.svg`: original artwork, unchanged byte for byte.
- `cm-easyrust-icon-small.svg`: optical small-size variant, 16 × 16 viewBox, transparent, original color #3381A8. Two ring segments retain the original diagonal breaks; the central C is simplified and thickened. The nominal ring and C thickness is 2 px, radial clearance is 1.5 px, and the geometric safe area is 1 px. The circular edges and diagonal cuts are antialiased; Lanczos can produce faint fringe pixels outside the geometric bounds. No manual pixel edits.

## Frame plan

| Size (px) | SVG | Main ICO encoding |
|---|---|---|
| 16, 20, 24 | Small | 32-bit DIB + AND mask |
| 32, 40, 48, 64, 96, 128 | Original | 32-bit DIB + AND mask |
| 256 | Original | PNG |
| 512 | Original | PNG file only |

The full SVG remains preferable at 32 px when displayed at native size. The eight main PNGs from 32 to 512 px are unchanged from v1. The main `cm-easyrust.ico` has ten frames and should be used for both Windows EXE icons.

## Tray

For the current loader that takes the largest frame and Windows scales it down, use the separate `cm-easyrust-tray.ico` (one 32 px DIB frame derived from the small SVG) or `png/cm-easyrust-tray-32.png` if a PNG is required. Do not copy the full 10-frame application ICO into this particular tray resource. The contact sheet compares the full and small 32 px artwork downscaled to 16 px. This is a Lanczos simulation, not a native Windows rendering test. A future DPI-aware loader can select native-size frames directly; no code change is included here.

## Reproduction

Python, CairoSVG, Pillow; verified with Python 3.13.5, CairoSVG 2.8.2, Pillow 12.3.0. CairoSVG also requires its usual native Cairo runtime. Install the two Python packages and run from any working directory:

```sh
python -m pip install CairoSVG==2.8.2 Pillow==12.3.0
python /path/to/generate-icons.py
python /path/to/verify-icons.py
```

The generator renders SVG at 4× target size, downsamples using Lanczos, outputs RGBA PNGs and constructs the ICO entries with bottom-up BGRA DIBs and padded 1-bit AND masks. The verifier parses the ICO independently, compares decoded pixels and every AND-mask bit, checks byte-identical regeneration, and makes `contact-sheet.png`. Byte-identical regeneration was verified in this environment; different Cairo/Pillow/native library versions may produce different results.

## Delivery / integration

- Main EXE icons: `res/icon.ico` and `flutter/windows/runner/resources/app_icon.ico` should receive the complete main ICO.
- Tray: use the separate single-frame tray ICO/PNG where appropriate.
- GUI SVG and existing full-size PNG: keep original artwork.
- Keep both SVG sources and generation scripts in the CM resource island; update the existing resource integration script separately.
- No repository, workflow, runtime or licensing changes were made.

See `contact-sheet.png` and `verification.md`. Native Windows 7/10/11, title bar, taskbar, Explorer, Alt-Tab and DPI behavior still need testing in actual builds.
