"""Concrete R175r1 full-state callee integration. No source monkeypatches."""
import importlib.util,pathlib,sys,hashlib
D=pathlib.Path(__file__).resolve().parent;P=D.parent/'sptm-svc-route-r175'
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
# Frozen route's documented module-search dependency, limited to import scope.
sys.path.insert(0,str(P))
try:base=load('r178_frozen_r175r1',P/'repair-r1/route.py')
finally:sys.path.pop(0)
if pathlib.Path(base.owner.__file__).resolve()!=P/'owner.py':raise ImportError('wrong frozen owner module identity')
metadata=load('r178_metadata',D/'metadata.py');walk=load('r178_walk',D/'walk.py');sparse=load('r178_sparse',D/'sparse.py');search=load('r178_search',D/'search.py');cold=load('r178_cold',D/'cold.py')
B=base.B
resolver=load('r178_resolver',D/'resolver.py')
TLBI_PATH=D.parent/'sptm-tlbi-cache-r180/tlbi.py'
if hashlib.sha256(TLBI_PATH.read_bytes()).hexdigest()!='0a8490d6304f3b2d15806a9ed54f0fda55183e57fcede60eb6eb88a4f55d7972':raise ImportError('R180 frozen source mismatch')
tlbi=load('r178_frozen_r180',TLBI_PATH)
class Route(base.Route):
 def resolver_8c08c(self):return resolver.run(self)
 def stop(self,pc,reason):raise base.Stop(pc,reason)
 def need_arch(self,method,pc,*args):
  self.s['pc']=B+pc
  if not hasattr(self.a,method):self.stop(pc,'NEED_ARCH_AUTHORITY '+method)
  return getattr(self.a,method)(B+pc,*args)
 def acquire_read(self,pc,address,width):
  self.s['pc']=pc
  if not hasattr(self.m,'acquire_read'):self.stop(pc-B,'NEED_ACQUIRE_READ_AUTHORITY')
  return self.m.acquire_read(pc,address,width)
 def diagnostic(self,entry):
  cold.diagnostic(self,entry);self.stop(self.s['pc']-B,'diagnostic returned; local successor not admitted')
 def invoke(self,pc,target,continuation):
  implementations={B+0x86990:metadata.run,B+0x86694:walk.run,B+0x8d558:sparse.run,B+0x6cf54:search.run,B+0x8d520:search.comparator,B+0x86c4c:tlbi.run,B+0x6b924:tlbi.cache,B+0x6b8f8:tlbi.leaf}
  if target not in implementations:return super().invoke(pc,target,continuation)
  self.trace.append(dict(kind='fullstate-local-call',pc=hex(B+pc),target=hex(target),continuation=hex(B+continuation),arguments=list(self.x[:8])))
  self.x[30]=B+continuation;self.s['pc']=target;implementations[target](self)
  if self.s['pc']!=B+continuation:self.stop(pc,'local callee did not return through actual LR')
 def target_calls(self):return Services(self)
class Services:
 """Direct use by existing target_calls ABI, retaining same owned Route."""
 def __init__(self,route):self.route=route
 def call(self,target,memory,arch,state):
  r=self.route
  if (memory is not r.m) or (arch is not r.a) or (state is not r.s):raise ValueError('different memory/architecture/state')
  if target!=B+0x86990:raise ValueError('unsupported target')
  metadata.run(r)
def production_admission():return base.production_admission()
