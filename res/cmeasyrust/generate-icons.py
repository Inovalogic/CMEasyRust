#!/usr/bin/env python3
"""Render full and small SVG variants; generate Windows ICO and tray PNG."""
from pathlib import Path
import io, struct
import cairosvg
from PIL import Image

ROOT = Path(__file__).resolve().parent
SVG = ROOT / 'cm-easyrust-icon.svg'
SMALL_SVG = ROOT / 'cm-easyrust-icon-small.svg'
SMALL_SIZES = (16,20,24)
SIZES = (16,20,24,32,40,48,64,96,128,256,512)
ICO_SIZES = (16,20,24,32,40,48,64,96,128,256)

def render(size, svg=None):
    if svg is None:
        svg = SMALL_SVG if size in SMALL_SIZES else SVG
    n = size * 4
    png = cairosvg.svg2png(url=str(svg), output_width=n, output_height=n)
    with Image.open(io.BytesIO(png)) as image:
        return image.convert('RGBA').resize((size,size), Image.Resampling.LANCZOS)

def ico_dib(image):
    # 32-bit BGRA XOR bitmap, followed by 1-bit AND mask (transparent iff alpha=0).
    w,h = image.size
    pixels = image.tobytes('raw','BGRA')
    stride = w*4
    xor = b''.join(pixels[y*stride:(y+1)*stride] for y in range(h-1,-1,-1))
    mask_stride = ((w+31)//32)*4
    alpha = image.getchannel('A').tobytes()
    mask = bytearray(mask_stride*h)
    for y in range(h):
        for x in range(w):
            if alpha[(h-1-y)*w+x] == 0:
                mask[y*mask_stride+x//8] |= 0x80 >> (x%8)
    header = struct.pack('<IiiHHIIiiII',40,w,h*2,1,32,0,len(xor),0,0,0,0)
    return header+xor+mask

def main():
    (ROOT/'png').mkdir(exist_ok=True)
    images = {s:render(s) for s in SIZES}
    for s,im in images.items():
        im.save(ROOT/'png'/f'cm-easyrust-{s}.png')
    tray = render(32, SMALL_SVG)
    tray.save(ROOT/'png'/'cm-easyrust-tray-32.png')
    tray_payload = ico_dib(tray)
    (ROOT/'cm-easyrust-tray.ico').write_bytes(struct.pack('<HHHBBBBHHII',0,1,1,32,32,0,0,1,32,len(tray_payload),22)+tray_payload)
    payloads=[]
    for s in ICO_SIZES:
        if s == 256:
            buf=io.BytesIO(); images[s].save(buf,format='PNG'); data=buf.getvalue()
        else:
            data=ico_dib(images[s])
        payloads.append(data)
    offset=6+16*len(ICO_SIZES)
    entries=[]
    for s,data in zip(ICO_SIZES,payloads):
        entries.append(struct.pack('<BBBBHHII',s%256,s%256,0,0,1,32,len(data),offset))
        offset+=len(data)
    (ROOT/'cm-easyrust.ico').write_bytes(struct.pack('<HHH',0,1,len(ICO_SIZES))+b''.join(entries)+b''.join(payloads))

if __name__ == '__main__':
    main()
