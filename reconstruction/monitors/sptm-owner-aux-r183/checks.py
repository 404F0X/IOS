"""Only new aux cases. Reuse fixture definitions without running old tests."""
import ast,pathlib,json,hashlib,os,traceback
import adapter
D=pathlib.Path(__file__).resolve().parent;B=adapter.B;IMAGE=D.parent/'sptm-interface-r26/normal-before.bin'
F=D.parent/'sptm-metadata-fullstate-r178/checks.py';tree=ast.parse(F.read_text())
defs=[n for n in tree.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in ('Memory','AcquireMemory','Arch','fixture')]
exec(compile(ast.fix_missing_locations(ast.Module(body=defs,type_ignores=[])),str(F)+' fixture-definitions-only','exec'))
class SoftwareArch(Arch):
 def barrier(self,pc,op,state):self.effects.append(['SYNTHETIC_BARRIER',hex(pc),op])
 def opaque(self,pc,word,state):self.effects.append(['SYNTHETIC_OPAQUE',hex(pc),hex(word)])
class MemoryWithRelease(AcquireMemory):
 def release_store(self,pc,a,n,v):self.effects.append(['SYNTHETIC_RELEASE',hex(pc),hex(a),n,v]);self.seed(a,v,n)
observations=[]
def observe(name,m,a,s,r,out):
 observations.append({'name':name,'out':out,'trace':r.trace,'memory':m.effects,'arch':a.effects,'x':list(s['x']),'q':[v.hex() for v in s['q']],'sp':s['sp'],'pc':s['pc'],'nzcv':s['nzcv']})
 (D/'observations.json').write_text(json.dumps(observations,indent=2)+'\n');print(json.dumps({'name':name,'out':out}))
inputs=list(D.glob('*.py'))+[F,IMAGE]+list((D.parent/'sptm-metadata-fullstate-r178').glob('*.py'))+[D.parent/'sptm-tlbi-cache-r180/tlbi.py',D.parent/'sptm-svc-route-r175/repair-r1/route.py',D.parent/'sptm-svc-route-r175/owner.py']
(D/'inputs.json').write_text(json.dumps({str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},indent=2)+'\n')
try:
 for size in (0,7,64,65,0x4000,0x8000):
  m,a,s,r=fixture();address=B+0xc0003;m.data[address-B:address-B+size]=bytes([0xa5])*size;s['x'][:3]=[address,size,(1<<64)-1];s['x'][30]=B+0x8fbcc
  try:r.invoke(0x8fbc8,B+0x6dcbc,0x8fbcc);out={'status':'RETURN','pc':s['pc']}
  except adapter.base.base.Stop as e:out={'status':'STOP','pc':e.pc,'reason':e.why}
  observe('length'+str(size),m,a,s,r,out)
  if size<0x8000:
   assert out['status']=='RETURN' and bytes(m.data[address-B:address-B+size])==bytes(size)
  else:
   assert out['pc']==B+0x6ba24 and out['reason']=='NEED_ARCH_AUTHORITY opaque'
   assert bytes(m.data[address-B:address-B+64])==bytes(64) and m.data[address-B+64]==0xa5
 m,a,s,r=fixture();s['x'][:3]=[B+0xc0000,8,7]
 try:r.invoke(0x8fbc8,B+0x6dcbc,0x8fbcc);raise AssertionError('bad bounds returned')
 except adapter.base.base.Stop as e:out={'status':'STOP','pc':e.pc,'reason':e.why}
 observe('invalid-bound',m,a,s,r,out);assert out['pc']==B+0x94a34 and s['x'][0]==B+0x544f
 m,_,s,_=fixture(MemoryWithRelease);a=SoftwareArch();r=adapter.Route(m,a,s);frame=m.integer(B+0x594e0)
 m.seed(frame+2,0,1);s['x'][1]=0;s['x'][2]=2
 out=r.run();observe('actual-owner-selects-aux-kind2',m,a,s,r,out)
 assert out['status']=='ERET_PENDING',out
 assert any(t.get('target')==hex(B+0x6dcbc) for t in r.trace)
 assert m.integer(frame,2)==0 and m.integer(frame+2,1)==2
 for p in D.glob('*.py'):compile(p.read_text(),str(p),'exec')
 (D/'result.json').write_text(json.dumps({'result':'PASS','new_cases':len(observations),'pid':os.getpid()},indent=2)+'\n');print('PASS new aux cases '+str(len(observations)))
except BaseException:
 (D/'primary-error.json').write_text(traceback.format_exc());raise
