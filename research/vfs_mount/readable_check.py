"""Compare readable C with the four saved new target paths; no target replay."""
import ctypes as C,subprocess
from association import *

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Pointer=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_int,C.POINTER(U))
class Services(C.Structure):
    _fields_=[('context',C.c_void_p),('read',Read),('write',Write),('pointer',Pointer)]
class Result(C.Structure):
    _fields_=[('stop_pc',U),('mount',U),('queue',U)]


def saved_state(name):
    data=json.loads((OUT/(name+'-state.json')).read_text());b,a,f=fixture()
    b.regions={int(k,16):bytearray.fromhex(v) for k,v in data['memory'].items()}
    b.image.overlay={int(k,16):v for k,v in data['image_overlay'].items()}
    a.pac.tokens={(k,m,t):p for k,m,t,p in data['software_pac_tokens']}
    return b,a,f


def persistent(rows,sp):
    return [(r[2]+i,v) for r in rows if r[0]=='w' and not sp-0x100<=r[2]<sp
            for i,v in enumerate(bytes.fromhex(r[3]))]


def run():
    so=OUT/'association.so'
    subprocess.run(['cc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                    '-o',str(so),str(ROOT/'research/vfs_mount/association.c')],check=True)
    lib=C.CDLL(str(so));lib.vfs_insmntque.argtypes=[C.POINTER(Services),U,U,U,U,C.POINTER(Result)]
    cases=[]
    for iterating in (False,True):
        label='iterating' if iterating else 'ordinary'
        for removing in (False,True):
            suffix='unlink' if removing else 'insert'
            b,a,f=saved_state(label+'-inserted') if removing else initial(iterating=iterating)
            target=json.loads((OUT/(label+('-unlinked' if removing else '-inserted')+'-state.json')).read_text())
            effects=json.loads((OUT/(label+'-'+suffix+'-effects.json')).read_text())
            errors=[];writes=[]
            @Read
            def rd(_,address,dst,n):
                try:C.memmove(dst,b.read_backing(address,n),n);return 0
                except Exception as exc:errors.append(str(exc));return -1
            @Write
            def wr(_,address,src,n):
                try:
                    value=C.string_at(src,n);b.write_backing(address,value)
                    writes.extend((address+i,v) for i,v in enumerate(value));return 0
                except Exception as exc:errors.append(str(exc));return -1
            @Pointer
            def ptr(_,value,modifier,auth,result):
                try:result[0]=a.pac.auth(value,modifier,'da') if auth else a.pac.sign(value,modifier,'da');return 0
                except Exception as exc:errors.append(str(exc));return -1
            services=Services(None,rd,wr,ptr);result=Result()
            rc=lib.vfs_insmntque(C.byref(services),B,THREAD,VNODE,0 if removing else MOUNT,C.byref(result))
            assert not rc and not errors,(label,suffix,rc,hex(result.stop_pc),errors)
            assert writes==persistent(effects,f.sp),(label,suffix,'ordered persistent writes')
            masks={r[2]+i for r in effects if r[0]=='w' and f.sp-0x100<=r[2]<f.sp for i in range(len(bytes.fromhex(r[3])))}
            for start,value in b.regions.items():
                expected=bytes.fromhex(target['memory'][hex(start)])
                assert all(v==expected[i] or start+i in masks for i,v in enumerate(value)),(label,suffix,hex(start))
            assert b.image.overlay=={int(k,16):v for k,v in target['image_overlay'].items()}
            cases.append(dict(case=label+'-'+suffix,persistent_regions_and_overlay_equal=True,
                ordered_persistent_write_bytes_equal=True,compiler_save_bytes_excluded=len(masks),
                mount_link_retained_after_unlink=removing))
    report=dict(result='PASS',new_c_cases=len(cases),cases=cases,original_target_cases_rerun=False,
                pointer_service='retained explicit SoftwarePAC identity ABI, not a hardware PAC algorithm')
    (OUT/'readable-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':run()
