"""Single pinned producer identities, no producer callback invocation."""
import importlib,importlib.util,sys,hashlib,threading,json
from pathlib import Path
D=Path(__file__).resolve().parent;F=D.parent;L=F/'apfs-vnode-pagein-r77';R=F/'osruntime-monitor-r89';K=F/'osruntime-kernel-r99/repair-r2'
sys.path[:0]=[str(L),str(R)]
BINDINGS=json.loads((D/'type-sources.json').read_text())
def pinned(name,path,expected=None):
 if hashlib.sha256(path.read_bytes()).hexdigest()!=BINDINGS[str(path.resolve())]:raise ValueError('pinned producer source')
 if name in sys.modules:m=sys.modules[name]
 else:
  spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m)
 if Path(m.__file__).resolve()!=path.resolve():raise ValueError('module source identity '+name)
 if expected and hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise ValueError('source hash '+name)
 return m
runtime=pinned('runtime',L/'runtime.py','1fa1784c78b9de6667f4a36d2c116f834031954f7fb13d549e81e5cf94423bea')
engine=pinned('engine',L/'engine.py','cf2e00f2c74a9c8a47e64e3072daaca24676fb54a110bfb26750170deaec86a4')
physical=pinned('r110_approved_physical',L/'physical.py','f3fc5e809b6350a073ad4c727b933527cecec9bbf948dd07753f615017bcf39e')
# These owned approved modules use semantic/provider imports from pinned R89.
semantic=pinned('semantic',R/'semantic.py')
profile=pinned('profile',R/'profile.py')
provider=pinned('provider',R/'provider.py')
session=pinned('r110_approved_session',K/'session_adapter.py')
authority=pinned('r110_approved_authority',K/'authority.py')
from providers import store_class
SelectedStore=store_class(physical)
LOCK=type(threading.RLock())
def u(v,b=64):return type(v)is int and 0<=v<1<<b
def validate(i,RoutineInputs,SoftwareProfile,ContextType):
 if type(i)is not RoutineInputs or type(i.profile)is not SoftwareProfile:raise ValueError('exact input/profile type')
 if type(i.frame800)is not runtime.Frame or type(i.software_pac)is not runtime.SoftwarePAC or type(i.arch)is not engine.Arch or type(i.store)is not SelectedStore:raise ValueError('approved concrete producer required')
 f=i.frame800;p=i.software_pac;a=i.arch;s=i.store
 for obj,name,expected in ((p,'sign',runtime.SoftwarePAC.sign),(p,'auth',runtime.SoftwarePAC.auth),(a,'operation',engine.Arch.operation),(s,'typed_write',SelectedStore.typed_write),(s,'typed_read',SelectedStore.typed_read)):
  method=getattr(obj,name)
  if getattr(method,'__func__',None)is not expected or getattr(method,'__self__',None)is not obj:raise ValueError('producer method identity')
 if a.pac is not p:raise ValueError('PAC/Arch identity')
 if type(p.keys)is not dict or set(p.keys)!=set(('ia','ib','da','db')) or any(type(v)is not bytes for v in p.keys.values()) or type(p.tokens)is not dict:raise ValueError('PAC shape')
 for k,v in p.tokens.items():
  if type(k)is not tuple or len(k)!=3 or k[0] not in p.keys or not u(k[1]) or not u(k[2]) or not u(v):raise ValueError('PAC token shape')
 if type(a.registers)is not dict or any(type(k)is not str or not u(v) for k,v in a.registers.items()):raise ValueError('Arch register shape')
 if not all(type(v)is str and v for v in (i.owner,i.domain,i.caller_receipt,i.profile.receipt)) or not u(i.pe) or i.pe==0 or not u(i.mapping_generation) or not u(i.fpcr,32) or not u(i.fpsr,32):raise ValueError('input field shape')
 if i.profile.pair_policy not in (None,'software-ordered-8byte-beats-retain-completed') or i.profile.ordinary_policy not in (None,'software-aligned-all-or-none-beat'):raise ValueError('software policy identity')
 if type(s.lock)is not LOCK or s.owner!=i.owner or s.live is not True or ('entry',i.pe) not in s.writers:raise ValueError('store owner/lock/writer')
 for name,t in [('regions',dict),('availability',dict),('sessions',dict),('contexts',list),('aliases',list),('history',list),('journal',list),('provenance',list)]:
  if type(getattr(s,name))is not t:raise ValueError('store field shape '+name)
 for base,data in s.regions.items():
  if not u(base) or type(data)is not bytearray or type(s.availability.get(base))is not bytearray or len(data)!=len(s.availability[base]):raise ValueError('PA data shape')
 if any(type(x)is not physical.Alias for x in s.aliases):raise ValueError('alias source type')
 if not any(x.domain==i.domain and x.generation==i.mapping_generation for x in s.aliases):raise ValueError('declared domain/generation')
 for key,ss in s.sessions.items():
  if type(ss)is not session.NativeSession or type(ss.authority)is not authority.StoreAuthority:raise ValueError('session authority type')
  if type(ss.state)is not semantic.State or type(ss.policy)is not provider.TargetPolicy or type(ss.policy.execution)is not profile.ExecutionProfile or semantic.identity(ss.state)!=ss.expected:raise ValueError('registered session state/profile identity')
  aa=ss.authority
  if aa.store is not s or aa.lock is not s.lock or aa.owner!=i.owner or aa.domain!=i.domain or aa.generation!=i.mapping_generation or key!=ss.state.session or aa.sessions.get(key)is not ss:raise ValueError('session authority binding')
  if not u(ss.state.pe) or ss.state.pe==0 or ss.state.generation!=i.mapping_generation:raise ValueError('session PE binding')
 if any(type(c)is not ContextType or c.i.store is not s or c.i.pe==i.pe for c in s.contexts):raise ValueError('existing context identity/duplicate PE')





