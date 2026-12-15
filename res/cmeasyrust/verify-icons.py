#!/usr/bin/env python3
"""Check ICO headers, raw BGRA pixels, AND masks and generate comparison sheet."""
from pathlib import Path
import importlib.util, io, struct, hashlib, subprocess, sys
from PIL import Image, ImageDraw, ImageFont
import cairosvg, PIL
ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('generator',ROOT/'generate-icons.py')
g=importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

def check_ico(path, sizes, images):
    data=path.read_bytes()
    assert struct.unpack_from('<HHH',data)==(0,1,len(sizes))
    lines=['Size | bpp | type | payload bytes | pixels | AND mask','---|---:|---|---:|---|---']
    expected_offset=6+16*len(sizes)
    for i,s in enumerate(sizes):
        w,h,c,r,planes,bpp,n,off=struct.unpack_from('<BBBBHHII',data,6+i*16)
        assert (w or 256,h or 256,c,r,planes,bpp)==(s,s,0,0,1,32)
        assert off==expected_offset and off+n<=len(data)
        expected_offset+=n
        payload=data[off:off+n]; expected=images[s]
        if payload.startswith(b'\x89PNG\r\n\x1a\n'):
            assert s==256
            actual=Image.open(io.BytesIO(payload)).convert('RGBA')
            typ='PNG'; mask_status='N/A'
        else:
            assert s<=128
            hdr=struct.unpack_from('<IiiHHIIiiII',payload)
            assert hdr[:6]==(40,s,2*s,1,32,0)
            stride=s*4; ms=((s+31)//32)*4
            assert len(payload)==40+stride*s+ms*s
            actual=Image.frombytes('RGBA',(s,s),payload[40:40+stride*s],'raw','BGRA',stride,-1)
            mask=payload[40+stride*s:]; alpha=expected.getchannel('A')
            for y in range(s):
                for x in range(ms*8):
                    bit=bool(mask[(s-1-y)*ms+x//8] & (128>>(x%8)))
                    assert bit==(x<s and alpha.getpixel((x,y))==0)
            typ='DIB'; mask_status='PASS'
        assert actual.tobytes()==expected.tobytes()
        lines.append(f'{s} x {s} | {bpp} | {typ} | {n} | PASS | {mask_status}')
    assert expected_offset==len(data)
    return '\n'.join(lines)

def sheet():
    bgcolors=['#FFFFFF','#F0F0F0','#202020','#000000']
    font=ImageFont.load_default(size=15); smallfont=ImageFont.load_default(size=12)
    width=1120; colw=265; start=22; rowh=152
    im=Image.new('RGB',(width, 860),'#E3E8ED'); d=ImageDraw.Draw(im)
    d.text((22,15),'CMEasyRust v2 | original / small-size SVG',font=font,fill='#102536')
    d.text((22,41),'Actual size (1x) and nearest-neighbour detail (4x). Tray resize is a Lanczos simulation, not Windows.',font=smallfont,fill='#334455')
    rows=[('Full SVG | 1x', [16,20,24,32,48],lambda s:g.render(s,g.SVG),1),('v2 selected | 1x',[16,20,24,32,48],g.render,1),('Full SVG | 4x',[16,20,24],lambda s:g.render(s,g.SVG),4),('Small SVG | 4x',[16,20,24],lambda s:g.render(s,g.SMALL_SVG),4),('Tray: full32 / small32 -> 16',[16,16],None,4)]
    for j,bg in enumerate(bgcolors):
        x=start+j*270; d.text((x,65),bg,font=smallfont,fill='#102536')
        for k,(label,sizes,render,scale) in enumerate(rows):
            y=88+k*rowh; d.rectangle((x,y,x+colw-8,y+rowh-6),fill=bg)
            ink='#182B3A' if j<2 else '#F0F0F0'
            d.text((x+8,y+6),label,font=smallfont,fill=ink)
            if k==4:
                for idx,svg in enumerate((g.SVG,g.SMALL_SVG)):
                    icon=g.render(32,svg).resize((16,16),Image.Resampling.LANCZOS)
                    xx=x+20+idx*116
                    d.text((xx,y+27),('full' if idx==0 else 'small'),font=smallfont,fill=ink)
                    im.paste(icon,(xx,y+48),icon); big=icon.resize((64,64),Image.Resampling.NEAREST); im.paste(big,(xx+25,y+48),big)
            else:
                cell=(colw-14)//len(sizes)
                for idx,s in enumerate(sizes):
                    icon=render(s); icon=icon.resize((s*scale,s*scale),Image.Resampling.NEAREST)
                    # 24*4 can exceed cell; use distinct centers with sufficient space across 3 columns
                    # Allocate nonuniform widths for 64/80/96px if enlarged.
                    if scale==4:
                        xx=x+5+sum(t*4+5 for t in sizes[:idx])
                    else: xx=x+5+idx*cell+(cell-icon.width)//2
                    d.text((xx,y+25),str(s),font=smallfont,fill=ink)
                    im.paste(icon,(xx,y+43),icon)
    im.save(ROOT/'contact-sheet.png')

def hashes():
    paths=sorted((ROOT/'png').glob('*.png'))+sorted(ROOT.glob('*.ico'))
    return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}

def main():
    first=hashes()
    subprocess.run([sys.executable,str(ROOT/'generate-icons.py')],cwd=ROOT.parent,check=True)
    assert first==hashes(), 'Output changed on regeneration'
    images={s:Image.open(ROOT/'png'/f'cm-easyrust-{s}.png').convert('RGBA') for s in g.SIZES}
    for s,im in images.items():
        assert im.size==(s,s) and im.getchannel('A').getextrema()==(0,255)
    tray=Image.open(ROOT/'png'/'cm-easyrust-tray-32.png').convert('RGBA')
    report=['# Verification','',f'Python {sys.version.split()[0]}, CairoSVG {cairosvg.__version__}, Pillow {PIL.__version__}.','', '## Main ICO',check_ico(ROOT/'cm-easyrust.ico',g.ICO_SIZES,images),'','## Tray ICO',check_ico(ROOT/'cm-easyrust-tray.ico',(32,),{32:tray}),'','## Reproducibility','Second generation from another working directory: PASS; all 14 PNG/ICO outputs byte-identical.','', 'Native Windows 7/10/11 display: NOT TESTED.','', '## SHA-256','```']
    report.extend(f'{h}  {p}' for p,h in first.items()); report.append('```')
    (ROOT/'verification.md').write_text('\n'.join(report)+'\n',encoding='utf-8')
    sheet()
if __name__=='__main__':main()
