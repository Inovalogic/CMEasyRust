#!/usr/bin/env python3
"""CMEasyRust: regenerate the application icon resources from the two vectors.

cm-easyrust-icon.svg        full artwork (512 viewBox) - 32 px and up, GUI logo, master raster
cm-easyrust-icon-small.svg  optical small-size variant (16 viewBox) - 16, 20, 24 px and the tray bitmap

Writes the upstream resource files in place and prints the base64 PNG for
src/ui.rs get_icon(). Rendering is identical to generate-icons.py: 4x
supersampling of the vector, Lanczos downscale. See MAPPING.md for what goes
where and README.md (graphics delivery) for the frame plan.

Run from the repository root:  python res/cmeasyrust/make-resources.py
Dependencies: CairoSVG 2.8.2, Pillow (not needed in CI, outputs are committed).
"""
import base64
import io
import struct
import sys
from pathlib import Path

import cairosvg
from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FULL = HERE / 'cm-easyrust-icon.svg'
SMALL = HERE / 'cm-easyrust-icon-small.svg'

# Frame plan of the application icon (both Windows executables): 32-bit DIB with AND
# mask up to 128 px, PNG at 256 px; 16-24 px from the small variant, the rest from the
# full artwork. Same layout and bytes as cm-easyrust.ico from the graphics delivery.
APP_ICON_FRAMES = (
    (16, SMALL, 'dib'), (20, SMALL, 'dib'), (24, SMALL, 'dib'),
    (32, FULL, 'dib'), (40, FULL, 'dib'), (48, FULL, 'dib'), (64, FULL, 'dib'),
    (96, FULL, 'dib'), (128, FULL, 'dib'), (256, FULL, 'png'),
)
# Tray: the loader (src/tray.rs) takes the largest frame and Windows scales it to the
# tray size, so one 32 px bitmap from the small variant (cm-easyrust-tray.ico).
TRAY_ICON_FRAMES = ((32, SMALL, 'dib'),)

ICO_TARGETS = {
    'res/icon.ico': APP_ICON_FRAMES,
    'flutter/windows/runner/resources/app_icon.ico': APP_ICON_FRAMES,
    'res/tray-icon.ico': TRAY_ICON_FRAMES,
}
PNG_TARGETS = {
    'res/icon.png': (1024, FULL),
}
UI_RS = (128, FULL)


def render(svg, size):
    n = size * 4
    png = cairosvg.svg2png(url=str(svg), output_width=n, output_height=n)
    with Image.open(io.BytesIO(png)) as image:
        return image.convert('RGBA').resize((size, size), Image.Resampling.LANCZOS)


def png_bytes(image):
    buf = io.BytesIO()
    image.save(buf, format='PNG')
    return buf.getvalue()


def ico_dib(image):
    # 32-bit BGRA XOR bitmap (bottom-up), then 1-bit AND mask (set iff alpha == 0).
    w, h = image.size
    pixels = image.tobytes('raw', 'BGRA')
    stride = w * 4
    xor = b''.join(pixels[y * stride:(y + 1) * stride] for y in range(h - 1, -1, -1))
    mask_stride = ((w + 31) // 32) * 4
    alpha = image.getchannel('A').tobytes()
    mask = bytearray(mask_stride * h)
    for y in range(h):
        for x in range(w):
            if alpha[(h - 1 - y) * w + x] == 0:
                mask[y * mask_stride + x // 8] |= 0x80 >> (x % 8)
    header = struct.pack('<IiiHHIIiiII', 40, w, h * 2, 1, 32, 0, len(xor), 0, 0, 0, 0)
    return header + xor + mask


def ico(images, frames):
    payloads = [png_bytes(images[(s, svg)]) if enc == 'png' else ico_dib(images[(s, svg)]) for s, svg, enc in frames]
    offset = 6 + 16 * len(frames)
    entries = []
    for (s, _, _), data in zip(frames, payloads):
        entries.append(struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    return struct.pack('<HHH', 0, 1, len(frames)) + b''.join(entries) + b''.join(payloads)


def main():
    wanted = {(s, svg) for frames in ICO_TARGETS.values() for s, svg, _ in frames}
    wanted.update(PNG_TARGETS.values())
    wanted.add(UI_RS)
    images = {key: render(key[1], key[0]) for key in sorted(wanted, key=lambda k: (k[0], k[1].name))}

    for target, frames in ICO_TARGETS.items():
        (ROOT / target).write_bytes(ico(images, frames))
        print(f'{target}: ' + ', '.join(f'{s}{"/png" if enc == "png" else ""}({svg.stem[12:] or "full"})' for s, svg, enc in frames))
    for target, key in PNG_TARGETS.items():
        (ROOT / target).write_bytes(png_bytes(images[key]))
        print(f'{target}: png {key[0]}x{key[0]} ({key[1].name})')

    svg_target = ROOT / 'flutter/assets/icon.svg'
    svg_target.write_bytes(FULL.read_bytes())
    print(f'flutter/assets/icon.svg: copy of {FULL.name}')

    b64 = base64.b64encode(png_bytes(images[UI_RS])).decode('ascii')
    print(f'src/ui.rs get_icon() (non-macOS branch), {UI_RS[0]}x{UI_RS[0]} PNG ({UI_RS[1].name}), replace the data URL with:')
    print(f'data:image/png;base64,{b64}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
