"""Exact R174 Frame/Bus entry; no scratch memory, PAC or service fabricated."""
from pathlib import Path
import ast,ctypes as C,json,pathlib
R=Path(__file__).resolve().parent;D=R.parents[2]/'firmware-runtime/apfs-vnode-pagein-r77';B=0xfffffff017000000;ENTRY=B+0x50f2c
# Only ABI definitions and the proven Native class; never execute engine.py's
# Unicorn imports or registration/fixture setup.
abi=ast.parse((D/'runtime.py').read_text())
nodes=[n for n in abi.body if isinstance(n,ast.ClassDef) and n.name in ('Frame','Env')]
U=C.c_uint64
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(D/'runtime.py')+':ABI','exec'))
tree=ast.parse((D/'engine.py').read_text());node=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Native')
exec(compile(ast.Module(body=[node],type_ignores=[]),str(D/'engine.py')+':Native','exec'))

def run_parser(bus,arch,frame,return_pc,*,entry=ENTRY):
 """x0=out(56 bytes), x1=source(56 bytes), x2=expression descriptor.

 Caller supplies real SP/stack, all registers, memory availability and arch
 authentication. The same frame and bus are mutated in actual instruction
 order, including on failure. No output tuple/boolean or clobber restoration.
 `entry=frame.pc` explicitly resumes an interrupted call after a separately
 implemented service, without resetting its frame. return_pc is an explicit
 execution boundary, not an injected return value. It must not be in this
 evaluator's mapped code; caller owns its ABI and authentication provenance.
 """
 old=dict(bus.code)
 engine=Native(bus,arch,frame,R/'map.so')
 if return_pc in bus.code:raise ValueError('return boundary overlaps evaluator source')
 bus.code={**old,**bus.code}
 frame.pc=entry
 stop=engine.run(return_pc)
 return dict(stop=stop,pc=frame.pc,frame=bytes(frame),returned=stop is None and frame.pc==return_pc)
