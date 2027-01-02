"""Actual driver+e118 configuration writer and property provenance."""
import argparse,bisect,json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader
from initializer_registry_discover import original
B=0xFFFFFE0000000000
ENTRY=B+0x8EB1904

def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fx=loader(kernel,artifact_root);cs=Cs(CS_ARCH_ARM64,0)
    a=ENTRY;hi=a+0x8000;data=original(raw,ap,a,hi-a)
    end=next(a+n for n in range(4,len(data),4) if data[n:n+4]==bytes.fromhex('7f2303d5'))
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(data[:end-a],a)]
    rows=[]
    for n,(p,w,m,op) in enumerate(words):
        if m=='adrp':
            r,target=op.split(', ');page=int(target.removeprefix('#'),16)
            for p2,w2,m2,op2 in words[n+1:n+4]:
                parts=op2.split(', ')
                if m2=='add' and len(parts)==3 and parts[1]==r and parts[2].startswith('#'):
                    address=page+int(parts[2][1:],16)
                    try:s=bytes(image.raw_byte(address+k) for k in range(160)).split(b'\0')[0]
                    except KeyError:continue
                    if s and all(32<=c<127 for c in s):rows.append(dict(pc=p2,address=hex(address),text=s.decode()))
    report=dict(entry=hex(a),end=hex(end),words=words,strings=rows,
        actual_caller=dict(pc=hex(B+0x8EB316C),driver='X19 -> X0 at8eb3168',callee=hex(ENTRY)),
        initial_zero_writes=[hex(B+0x8EB193C),hex(B+0x8EB1944),hex(B+0x8EB1948)],
        consumer=hex(B+0x8EA7B98))
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w) for w in words)+'\n')
    print(json.dumps(dict(entry=hex(a),end=hex(end),words=len(words),strings=rows)))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
