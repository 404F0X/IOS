"""Restore only own lock-group methods; expose actual immutable string bytes."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import send as s
import mapping
import lock_group
import make_mapping
from make_mapping import State as BaseState


class State(BaseState):
 def load(self,address,width,pc):
  for row in self.source.get('constant_ranges',[]):
   base=int(row['address'],16);data=bytes.fromhex(row['data_hex'])
   if base<=address and address+width<=base+len(data):
    value=int.from_bytes(data[address-base:address-base+width],'little')
    self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value,
        source='actual immutable string or strlen mask bytes'))
    return value
  return super().load(address,width,pc)


def restore_original(q,source,artifacts):
 path=Path(q)/'sep-lock-group/explicit-group-init-refcount-prefix/checkpoint.json.gz'
 saved,state,abi,frame=lock_group.restore(path,source,artifacts)
 state.__class__=State
 state.peer.addresses=tuple(int(row['address'],16) for row in source['constant_ranges'])
 # Clear the old engine's boundary marker, retaining actual PC/GPR/RAM.
 frame.error=frame.detail=0
 return saved,state,abi,frame


def restore(path,source,artifacts):
 saved,state,abi,frame=make_mapping.restore(path,source,artifacts,
  prefix='own retained raw-group method ABI continuation;')
 state.__class__=State
 state.peer.addresses=tuple(int(row['address'],16) for row in source['constant_ranges'])
 return saved,state,abi,frame


def build_readable(output):
 subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
  '-o',str(output),str(Path(__file__).with_suffix('.c'))],check=True)
 return output


def readable(state,name,destination,limit,library):
 failure=[];exceptions=[]
 def protect(fn,out=None):
  try:
   value=fn()
   if out is not None:out[0]=value
   return 1
  except s.NeedInput as exc:failure.append(exc.detail);return 0
  except BaseException as exc:exceptions.append(exc);return 0
 @s.READ
 def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
 @s.WRITE
 def write(ctx,pc,a,n,value):return protect(lambda:state.store(a,n,value,pc))
 @s.AUTH
 def auth(ctx,pc,key,raw,modifier,out):return protect(lambda:state.authenticate('IA' if key else 'DA',raw,modifier,pc),out)
 @s.CALL
 def call(ctx,pc,target,n,argv,out):
  def missing():raise s.NeedInput('service',pc=pc,target=target,args=list(argv[:n]))
  return protect(missing,out)
 env=s.Environment(None,read,write,auth,call);result=mapping.Result();lib=C.CDLL(str(library))
 method=lib.lock_group_finish
 method.argtypes=[C.POINTER(s.Environment),s.U,s.U,s.U,C.POINTER(mapping.Result)]
 status=method(C.byref(env),name,destination,limit,C.byref(result))
 if exceptions:raise exceptions[0]
 return dict(status=status,required=failure[0] if failure else None,x0=result.x0,stop_pc=result.stop_pc)
