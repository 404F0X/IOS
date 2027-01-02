"""Exact R182 Frame/Bus entry; no scratch memory, PAC or service fabricated."""
from pathlib import Path
import ast,ctypes as C,json,pathlib
R=Path(__file__).resolve().parent;D=R.parents[1]/'apfs-vnode-pagein-r77';B=0xfffffe0000000000;ENTRY=B+0x814f68c
# Only ABI definitions and the proven Native class; never execute engine.py's
# Unicorn imports or registration/fixture setup.
abi=ast.parse((D/'runtime.py').read_text())
nodes=[n for n in abi.body if isinstance(n,ast.ClassDef) and n.name in ('Frame','Env')]
U=C.c_uint64
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(D/'runtime.py')+':ABI','exec'))
tree=ast.parse((D/'engine.py').read_text());node=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Native')
exec(compile(ast.Module(body=[node],type_ignores=[]),str(D/'engine.py')+':Native','exec'))

def run(bus,arch,frame,return_pc,*,entry=ENTRY):
 """Caller owns source-issued target memory, registers and authentication.

 Same Bus/Frame, no allocator return injection or producer-order shortcuts.
 Entry may be current PC when explicitly resuming after an implemented service.
 """
 old=dict(bus.code);engine=Native(bus,arch,frame,R/'map.so')
 bus.code={**old,**bus.code};frame.pc=entry
 stop=engine.run(return_pc)
 return dict(stop=stop,pc=frame.pc,frame=bytes(frame),returned=stop is None and frame.pc==return_pc)
