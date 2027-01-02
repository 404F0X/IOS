"""Private server extension; shared worker builder stays unchanged."""
import argparse
import inspect
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import build as builder

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','artifact-root','base-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--request',action='store_true',help='extend the new default registry with its own manager/request producers')
    a=p.parse_args()
    builder.WINDOWS=((0x99F98,0x9A210),(0x87BA4,0x88034),
                     (0x3ACF0,0x3AD18),(0x3751C,0x37578),
                     (0x208E4,0x20904),(0x243C0,0x24498),
                     (0x110B4,0x111F0),(0x334C0,0x335B8),
                     (0x22F70,0x23214),(0x93AC8,0x93BEC),
                     (0x37378,0x373C0),(0x3AB3C,0x3ABB0),(0x3AC14,0x3AC18),
                     (0x147DC,0x147E0),(0x343DC,0x34400),(0x34478,0x34594),
                     (0x3CCDC,0x3CCE8),(0x1CB78,0x1CBB4),
                     (0x340C4,0x341A4),(0x347DC,0x34894),(0x34960,0x34964),
                     (0x34ABC,0x34BFC),(0x2AE44,0x2AF20),(0x9A584,0x9A5D4),
                     (0x9C330,0x9C334),(0xA560C,0xA561C),(0x24720,0x24788),
                     (0x10F40,0x110B8),(0xCD08,0xD0F4),
                     (0x33330,0x334C4),(0x342B0,0x343DC),
                     (0x2B86C,0x2B878),(0x3B590,0x3B5A8),(0x9595C,0x95968),
                     (0xBC80,0xBD2C),(0x11244,0x11740),(0xBD90,0xC418),
                     (0xD1BC,0xD6A0),(0xC540,0xC640),(0x20944,0x20A58),
                     (0x2401C,0x24168),(0x335EC,0x33784))
    if a.request:
        builder.WINDOWS+=((0x14458,0x149B4),(0x229DC,0x22A50),(0x203D8,0x208E4),
                          (0x3D2E8,0x3D324),(0x3CD5C,0x3CD60),
                          (0x3CD6C,0x3CD74),(0x3CD7C,0x3CD98),
                          (0x89968,0x89A6C),(0x88BF0,0x88C7C),
                          (0xA5480,0xA5494),(0x24788,0x24858))
    source=inspect.getsource(builder.build)
    source=source.replace("if instruction.mnemonic == 'prfm':", """if instruction.address == 0x9A088:
                assert instruction.mnemonic == 'ccmn' and op == 'w11, #1, #4, ne'
                body = 'if(cond(s,2)){a=(uint32_t)s->x[11];b=1;c=a+b;flags(s,a,b,c,32,0,0);}else{s->nzcv=4;}break;'
            elif instruction.mnemonic == 'movi' and op == 'v0.2d, #0000000000000000':
                body = 'memset(s->q[0],0,16);break;'
            elif instruction.mnemonic == 'movi' and op == 'v0.2d, #0xffffffffffffffff':
                body = 'memset(s->q[0],255,16);break;'
            elif instruction.address == 0x87E78:
                assert instruction.mnemonic == 'movi' and op.startswith('d1,')
                body = 'uint64_t v=0x000000ff000000ffULL;memcpy(s->q[1],&v,8);memset(s->q[1]+8,0,8);break;'
            elif instruction.address == 0x1CB88:
                assert instruction.mnemonic == 'dup' and op == 'v0.2d, x8'
                body = 'memcpy(s->q[0],&s->x[8],8);memcpy(s->q[0]+8,&s->x[8],8);break;'
            elif instruction.mnemonic == 'prfm':""")
    ns=dict(builder.__dict__)
    exec(compile(source,__file__+':private-server-lifter','exec'),ns)
    ns['build'](a.payload,a.artifact_root,a.base_directory,a.output)
