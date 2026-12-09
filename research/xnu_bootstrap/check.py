"""Finite tests of only the new joins. Synthetic stack/PAC are explicit."""
import ast,ctypes as C,json,pathlib,importlib.util,hashlib,struct
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from discover import R,P,F,B,raw,fixups,read
import adapter
abi=adapter.load_abi(str(P));Frame=abi.Frame
path=F/'apfs-vnode-pagein-r77/runtime.py'
spec=importlib.util.spec_from_file_location('bootstrap_test_runtime',path)
runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime)
nodes=[n for n in ast.parse((F/'apfs-vnode-pagein-r77/engine.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name in ('Bus','Arch')]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'existing Bus/Arch','exec'))
fx=fixups();RETURN=0x60000
def fixture():
 keys={k:hashlib.sha256(('explicit test PAC '+k).encode()).digest() for k in ('ia','ib','da','db')}
 pac=runtime.SoftwarePAC(keys);image=runtime.StrictImage(raw,0x8000,fx,pac)
 bus=Bus(image);bus.declare(0x30000,bytes(0x4000))
 frame=Frame();frame.sp=0x34000;frame.x[30]=RETURN
 return bus,Arch(pac,{}),frame
results={}
# The new suffix passes caller values, then stops at the existing arm_init's
# first mandatory architecture operation. No CPU or thread input is installed.
bus,arch,f=fixture();f.pc=adapter.ENTRY;f.x[26]=0x40000;f.x[27]=0x50000
class MissingArch:
 def operation(self,*args):raise KeyError('test: architecture absent')
r=adapter.run(bus,MissingArch(),f,RETURN,artifact_root=P)
assert (f.x[0],f.x[1],f.pc,f.error)==(0x40000,0x50000,B+0x814f68c,3),(r,f.pc)
results['handoff']=dict(result=r,x0=hex(f.x[0]),x1=hex(f.x[1]))
# Bootstrap computes real table/count/comparator before reaching qsort.
bus,arch,f=fixture();f.pc=B+0x8730bb0
r=adapter.run(bus,arch,f,RETURN,artifact_root=P)
assert f.pc==B+0x84e57b0 and f.x[0]==B+0xac6f258 and f.x[1]==(0xac7f728-0xac6f258)//24 and f.x[2]==24,r
assert arch.pac.auth(f.x[3],0xe4fe,'ia')==B+0x8730f10
results['bootstrap_sort_boundary']=dict(result=r,table=hex(f.x[0]),count=int(f.x[1]),width=int(f.x[2]),comparator=hex(B+0x8730f10))
# Exercise the real signed callback load with an explicitly isolated prestate
# at CE8. This is a local call-edge test, not an initialized startup cursor.
bus,arch,f=fixture();f.pc=B+0x8730ce8;f.x[22]=B+0xac6fe58
r=adapter.run(bus,arch,f,B+0x872d778,artifact_root=P)
assert r['returned'] and f.pc==B+0x872d778 and f.x[0]==0 and f.x[30]==B+0x8730cf4,r
assert any(e[0]=='event' and e[1]==B+0x8730cf0 and e[-1]==B+0x872d778 for e in bus.log)
results['isolated_actual_table_edge']=dict(result=r,arg=hex(f.x[0]),lr=hex(f.x[30]),table_entry=hex(B+0xac6fe58),prestate='isolated callback window; earlier initializers not run')
# Normal dispatcher entry reads the real initial cursor from the image and
# keeps the first missing logging/callback boundary; no qsort result installed.
bus,arch,f=fixture();f.pc=B+0x8730c94;f.x[0]=3
r=adapter.run(bus,arch,f,RETURN,artifact_root=P)
assert not r['returned'],r
results['unsorted_image_dispatcher_boundary']=dict(result=r,pc=hex(f.pc),cursor=hex(f.x[22]),phase=int.from_bytes(bus.image.read(B+0x7a92e04,4),'little'),note='raw image table is unsorted; production requires qsort execution')
(R/'checks.json').write_text(json.dumps(results,indent=2));print(json.dumps(results,indent=2))
