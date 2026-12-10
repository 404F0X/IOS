from pathlib import Path
R=Path(__file__).resolve().parent
base=R.parents[1]/'firmware-runtime/oskext-initialize-r171/build.py'
s=base.read_text().replace("D=R.parent/'apfs-vnode-pagein-r77'","D=R.parents[1]/'firmware-runtime/apfs-vnode-pagein-r77'").replace('B=0xfffffe0000000000','B=0xfffffff017000000').replace("R/'prepare.py'","R/'prepare.py'")
s=s.replace("raw=(target/'kernelcache.macho').read_bytes();assert hashlib.sha256(raw).hexdigest()=='6785c2b84d7a3ac536121f90376c5da57e625bf1af9ae3f83bcae7356f52b854'", "raw=(P/'firmware/txm.iphoneos.release.im4p.payload').read_bytes();assert hashlib.sha256(raw[0x4a3b8:0x4b48c]).hexdigest()=='00dd63778f574141ad3d1edc32a16a938ef8c0587e7e0ec57e51e304e912379d'")
s=s.replace('((0x85a59e0,0x85a6280),(0x85a6280,0x85a6f58),(0x85edda0,0x85ede14),(0x85edf24,0x85edfc0))','((0x4e3b8,0x4f42c),(0x4f644,0x4f91c),(0x4fbc4,0x4fd30),(0x4fd30,0x4fe78))').replace('off=start-0x7004000;data=raw[off:end-0x7004000]','off=start-0x4000;data=raw[off:end-0x4000]')
s=s.replace('assert not unsupported,unsupported',"(R/'unsupported.json').write_text(json.dumps(unsupported,indent=2));assert not unsupported,unsupported")
s=s.replace("(R/'map.c').write_bytes((D/'map.c').read_bytes())", "(R/'map.c').write_text((D/'map.c').read_text().replace('0xfffffe0000000000ULL','0xfffffff017000000ULL').replace('if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;',''))")
(R/'build.py').write_text(s)
