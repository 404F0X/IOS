"""Exact frozen R178 source composition; no shared-module mutation."""
import pathlib,importlib.util,hashlib
D=pathlib.Path(__file__).resolve().parent
def load(n,p):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
base=load('r183_frozen_r178',D.parent/'sptm-metadata-fullstate-r178/adapter.py');aux=load('r183_aux',D/'aux.py');B=base.B
class Route(base.Route):
 def invoke(self,pc,target,continuation):
  bodies={B+0x6dcbc:aux.run,B+0x6b9e0:aux.zero,B+0x6c160:aux.panic}
  if target not in bodies:return super().invoke(pc,target,continuation)
  self.trace.append({'kind':'owner-aux-local-call','pc':hex(B+pc),'target':hex(target),'continuation':hex(B+continuation),'arguments':list(self.x[:8])})
  self.x[30]=B+continuation;self.s['pc']=target;bodies[target](self)
  if self.s['pc']!=B+continuation:self.stop(pc,'callee failed actual LR continuation')
