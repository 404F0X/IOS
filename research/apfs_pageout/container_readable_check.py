"""One new compiled semantic projection, using accepted saved target outputs."""
import ctypes as C,json,pathlib,subprocess
HERE=pathlib.Path(__file__).resolve().parent
OUT=pathlib.Path('runs/apfs-container');state=json.loads((OUT/'continued-container-state.json').read_text())
mem={int(k,16):bytes.fromhex(v) for k,v in state['memory'].items()};undefined=set(state['uninitialized'])
def get(a,n=8):
 assert not any(v in undefined for v in range(a,a+n))
 base=next(b for b,v in mem.items() if b<=a and a+n<=b+len(v))
 return int.from_bytes(mem[base][a-base:a-base+n],'little')
class Geometry(C.Structure):
 _fields_=[('header',C.c_uint64),('device',C.c_uint64),('parent',C.c_uint64),
 ('unit',C.c_uint32),('blocks_per_unit',C.c_uint32),('blocks_per_4k',C.c_uint32),('log',C.c_ubyte),('flags',C.c_ubyte*6)]
subprocess.run(['cc','-shared','-fPIC','-O1','-o',str(OUT/'geometry.so'),str(HERE/'container_geometry.c')],check=True,timeout=20)
lib=C.CDLL(str(OUT/'geometry.so'));lib.apfs_container_geometry.argtypes=[C.c_uint32,C.c_uint32,C.POINTER(C.c_uint32),C.c_uint64,C.c_uint64,C.c_uint64,C.POINTER(Geometry)]
node,req=0x200000,0x210000
flags=(C.c_uint32*6)(*[get(req+x,4) for x in (0x28,0x2c,0x30,0x34,0x38,0x3c)])
r=Geometry();assert lib.apfs_container_geometry(get(0x208024,4),get(req,4),flags,get(node+0x38),get(req+0x18),get(node),C.byref(r))==0
assert [r.header,r.device,r.parent]==[get(node+o) for o in (0xc0,0xc8,0xd0)]
assert [r.unit,r.blocks_per_unit,r.blocks_per_4k,r.log]==[get(node+0x140,4),get(node+0x144,4),get(node+0x148,4),get(node+0x14c,1)]
assert list(r.flags)==[get(node+x,1) for x in (0x12b,0x12c,0x12d,0x12f,0x130,0x131)]
report=dict(compiled=True,target_produced_geometry_projection_equal=True,inputs='saved target-generated NXSB and explicit constructor request',prior_checks_reexecuted=False)
(OUT/'readable-checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report))
