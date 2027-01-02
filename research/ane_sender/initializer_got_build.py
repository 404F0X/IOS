"""Append the four actual arm_init guard-publication words; reuse the AP map."""
import argparse
import inspect
from pathlib import Path
import build_afpp as private
from initializer_got import macho

WINDOWS=((0xFFFFFE000814FE28,0xFFFFFE000814FE38),)

def build(kernel,payload,artifact_root,base_directory,output):
    raw=kernel.read_bytes();outer=macho(raw)
    original=private.builder.read_va
    def read(data,segments,address,size):
        if address<0x100000000:return original(data,segments,address,size)
        s=next(s for s in outer['segments'] if s['va']<=address and address+size<=s['va']+s['file_size'])
        offset=s['file_offset']+address-s['va']
        return raw[offset:offset+size]
    ns=dict(private.builder.__dict__,read_va=read,WINDOWS=WINDOWS)
    exec(compile(inspect.getsource(private.builder.build),__file__+':guard-only','exec'),ns)
    ns['build'](payload,artifact_root,base_directory,output)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
