"""Lift the actual OSSymbol bootstrap constructor and direct allocation callees."""
import inspect,json
import build_afpp as private
from initializer_got import macho

def build(kernel,payload,artifact_root,base_directory,discovery,output):
    raw=kernel.read_bytes();outer=macho(raw)
    found=json.loads(discovery.read_text())
    windows=tuple((int(f['entry'],16),int(f['end'],16)) for f in found['publishers']+found['dependencies'])
    original=private.builder.read_va
    def read(data,segments,address,size):
        if address<0x100000000:return original(data,segments,address,size)
        s=next(s for s in outer['segments'] if s['va']<=address and address+size<=s['va']+s['file_size'])
        off=s['file_offset']+address-s['va'];return raw[off:off+size]
    source=inspect.getsource(private.builder.build).replace("if instruction.mnemonic == 'prfm':", """if instruction.address == 0xFFFFFE0008085314 and instruction.bytes == bytes.fromhex('0021358b'):
                # ADD (extended register), UXTH, shift 0. Capstone labels it
                # 'extension'; preserve the actual 64-bit add and low16 input.
                body='s->x[0]=s->x[8]+(uint16_t)s->x[21];break;'
            elif instruction.mnemonic == 'movi' and op == 'v0.2d, #0000000000000000':
                body='memset(s->q[0],0,16);break;'
            elif instruction.mnemonic == 'prfm':""")
    ns=dict(private.builder.__dict__,read_va=read,WINDOWS=windows)
    exec(compile(source,__file__+':private-pool-lift','exec'),ns)
    ns['build'](payload,artifact_root,base_directory,output)
if __name__=='__main__':
    import argparse
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','base-directory','discovery','output'):
        p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
