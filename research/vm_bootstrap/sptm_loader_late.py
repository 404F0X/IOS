"""Independent pinned-m1n1 late loader data stage, through BootArgs2252.

ADT codecs and oslog/BootArgs components are explicit existing dependencies.
Randomness, LPOL bytes and AMCC/service effects are caller-supplied inputs.
"""
from __future__ import annotations
import copy,struct
from types import SimpleNamespace
import sptm_loader_tail as tail
import sptm_adt_source as adt_source
import sptm_bootargs_source as ba

class MissingInput(RuntimeError):pass
class MissingService(RuntimeError):pass
def serial(v):
 if isinstance(v,bytes):return dict(bytes=v.hex())
 if isinstance(v,(tuple,list)):return[serial(x)for x in v]
 if isinstance(v,dict):return{k:serial(x)for k,x in v.items()if not k.startswith('_')}
 return v

class Node:
 """Observe source property/node writes, retaining the proven original codec."""
 def __init__(self,e,n):object.__setattr__(self,'e',e);object.__setattr__(self,'n',n)
 def __getitem__(self,key):return Node(self.e,self.n[key])
 def __iter__(self):return(Node(self.e,n)for n in self.n)
 def __getattr__(self,key):return getattr(self.n,key)
 def __setattr__(self,key,value):
  setattr(self.n,key,value);self.e.events.append(dict(kind='property-write',line=self.e.line,path=self.n._path,key=key.replace('_','-').replace('--','_'),value=serial(value)))
 def getprop(self,name,default=None):return self.n.getprop(name,default)
 def create_node(self,name):
  n=self.n.create_node(name);self.e.events.append(dict(kind='create-node',line=self.e.line,path=n._path));return Node(self.e,n)

class LateEffects:
 def __init__(self,c,allocation,*,read,write,random_bytes,oslog,bootargs,amcc=None):
  if allocation['status']!='ALLOCATION_STAGE_COMPLETE' or allocation['allocation_end_candidate']!=allocation['cursor']:raise MissingInput('complete allocation-stage producer required')
  self.c=c;self.allocation=allocation;self.read=read;self.write=write;self.random_bytes=random_bytes;self.oslog=oslog;self.bootargs=bootargs;self.amcc=amcc
  self.line=2163;self.events=[];self.published=[];self.attempts=[];self.entropy_calls=0;self.context={};self.writer_called=False;self.final_top=None
  adt=adt_source.original_functions()[0];self.codec=adt;self.tree=adt.ADTNode(adt.ADTNodeStruct.parse(bytes.fromhex(c['raw_tree'])))
  mm=self.tree['chosen']['memory-map']
  for key,pair in allocation['memory_map'].items():setattr(mm,key,tuple(pair))
  raw=bytes.fromhex(c['bootargs_raw']);self.revision=struct.unpack_from('<H',raw)[0];self.tba=ba.schema(self.revision).parse(raw)
  self.adt=Node(self,self.tree);p=c['tail_input']['prefix'];abi=p['allocation_abi'];self.guest_base=abi['guest_base'];self.phys_base=abi['physical_base'];self.mem_size=abi['ram_end']-self.phys_base
  self.entry_order=[r['name']for r in p['rows']]+[r['name']for r in allocation['rows']if r['line']==2158]
 def at(self,line):self.line=line
 def token(self,n):
  i=self.entropy_calls;self.entropy_calls+=1;self.events.append(dict(kind='entropy-request',line=self.line,index=i,length=n))
  if self.random_bytes is None:raise MissingInput('raw entropy callback')
  value=bytes(self.random_bytes(i,n))
  if len(value)!=n:raise MissingInput('raw entropy length')
  self.events.append(dict(kind='entropy-return',line=self.line,index=i,data=value.hex()));return value
 def set_context(self,name,value):
  self.context[name]=value;self.events.append(dict(kind='context-write',line=self.line,name=name,value=value))
 def lpol_read(self,pa,n):
  self.events.append(dict(kind='LPOL-read',line=self.line,address=pa,length=n));return self.read(pa,n)
 def amcc_create(self,ranges):
  self.events.append(dict(kind='VirtualAMCC',line=self.line,ranges=serial(ranges)))
  if self.amcc is None:raise MissingService('VirtualAMCC source constructor')
  return self.amcc(self,ranges)
 def tracer(self,*args,**kw):
  self.events.append(dict(kind='add-tracer',line=self.line,arguments=serial(args)))
  if self.c.get('tracer_callback')is None:raise MissingService('add_tracer')
  return self.c['tracer_callback'](*args,**kw)
 def remove_oslog(self):
  self.events.append(dict(kind='oslog-call',line=self.line))
  if self.oslog is None:raise MissingService('existing oslog component')
  self.oslog(self)
 def publication_write(self,address,data):
  data=bytes(data);item=dict(line=self.line,address=address,length=len(data),data=data.hex());self.attempts.append(item);self.events.append(dict(kind='BootArgs-write-attempt',**item));self.write(address,data);self.published.append(item);self.events.append(dict(kind='BootArgs-published',line=self.line,address=address,length=len(data)))
 def write_bootargs(self,top):
  self.writer_called=True;self.events.append(dict(kind='BootArgs-writer-call',line=self.line,top=top))
  if self.bootargs is None:raise MissingService('existing BootArgs component')
  self.bootargs(self,top)
  if not self.published:raise MissingService('BootArgs writer issued no publication')
  self.final_top=top
 def result(self,pending=None):
  raw=self.tree.build();tba_raw=ba.schema(self.revision).build(self.tba)
  return dict(status='PENDING'if pending else'BOOTARGS_PUBLISHED',pending=pending,events=copy.deepcopy(self.events),context=copy.deepcopy(self.context),tree_raw=raw.hex(),tba_raw=tba_raw.hex(),BootArgs_write_attempts=copy.deepcopy(self.attempts),BootArgs_published=copy.deepcopy(self.published),writer_called=self.writer_called,top_of_kernel_data=self.final_top,allocation_end=self.allocation['allocation_end_candidate'],final_bootargs_published=self.final_top is not None,final_DT_published=False,native_boot_admission=False,source_commit=tail.PIN,source_range=[2163,2252])

def der_one(data,at=0):
 """Independent definite-length BER/DER subset for raw IM4M data controls.

 Supports constructed lists, integer/bool, strings, octets and NULL. Unknown
 primitive application/private values stay bytes; indefinite length is strict.
 """
 first=data[at];at+=1;nr=first&31
 if nr==31:
  nr=0
  while True:
   b=data[at];at+=1;nr=(nr<<7)|(b&127)
   if not b&128:break
 n=data[at];at+=1
 if n&128:
  count=n&127
  if not count:raise MissingInput('indefinite-length LPOL ASN.1')
  n=int.from_bytes(data[at:at+count],'big');at+=count
 end=at+n
 if end>len(data):raise ValueError('truncated LPOL ASN.1')
 raw=data[at:end]
 if first&32:
  value=[]
  while at<end:_,part,at=der_one(data,at);value.append(part)
 elif first&192:value=raw
 elif nr==2:value=int.from_bytes(raw,'big',signed=bool(raw and raw[0]&128))
 elif nr==1:value=bool(raw and raw[0])
 elif nr==5:value=None
 elif nr in(12,18,19,20,22,26):value=raw.decode('utf-8'if nr==12 else'ascii')
 else:value=raw
 return nr,value,end
def im4m_object(obj):
 if type(obj)is not list:return obj
 out={}
 for entry in obj:
  key,value=entry[0];out[key]=im4m_object(value)
 return out

def run_late(c,allocation,*,read,write,random_bytes,oslog,bootargs,amcc=None):
 """Run only from this recipient's complete tail allocation result."""
 e=LateEffects(c,allocation,read=read,write=write,random_bytes=random_bytes,oslog=oslog,bootargs=bootargs,amcc=amcc);pending=None
 try:
  tree=e.adt;mm=tree['chosen']['memory-map'];p=c['tail_input']['prefix'];images=p['images'];cl4=c['cl4_present']
  e.at(2163);mm.slide=(e.phys_base,e.guest_base-e.phys_base)
  e.at(2164);mm.TXM_entry=(images['TXM']['entry'],0)
  e.at(2165);mm.TXM_virt=(0,0)
  e.at(2167);mm.BootKC_entry=(images['BootKC']['entry'],0)
  e.at(2168);mm.BootKC_virt=(0,0)
  if cl4:
   e.at(2172);exclave=tree.create_node('/chosen/exclave-memory-map')
   for name in e.entry_order:
    if name in('ExclaveOSTrustCache','ExclaveOSIntegrityCatalog'):
     e.at(2175);node=exclave.create_node(name);e.at(2176);node.range=struct.pack('<QQ',*mm.getprop(name))
   e.at(2177);mm.CL4_entry=(0,0)
   e.at(2178);mm.CL4_virt=(0,0)
   e.at(2179);mm.CL4_dummypage=(0,0)
   e.at(2180);tree['chosen'].cl4_entropy=e.token(0xc0)
   e.at(2181);tree['product'].exclaves_enabled=1
   e.at(2182);tree.create_node('/chosen/exclave-misc').bootargstring=e.tba.cmdline
  e.at(2184);mm.SPTM_rm=(mm.SPTM_ro[0],mm.SPTM_ro[1]+mm.SPTM_rx[1]+mm.SPTM_rw[1]+mm.SPTM_le[1])
  if c['mode']==1:
   start=mm.CL4_rx[0]if cl4 else mm.DeviceTree[0];ranges={'c':(start,mm.SPTM_rx[0]+mm.SPTM_rx[1]-1),'d':(mm.TXM_ro[0],mm.BootKC_rs[0]+mm.BootKC_rs[1]-1)}
   e.at(2198);amcc_object=e.amcc_create(ranges)
   for address in amcc_object.registers:e.at(2200);e.tracer((address,4),'SPTM AMCC','HOOK',read=amcc_object.read,write=amcc_object.write)
  e.at(2203);e.set_context('entry',mm.SPTM_ro[0]+images['SPTM']['entry'])
  e.at(2204);e.set_context('adt_base',mm.DeviceTree[0])
  e.at(2205);e.set_context('bootargs_off',mm.BootArgs[0]-e.guest_base)
  e.at(2207);hib=tree.create_node('/chosen/hibernation')
  e.at(2208);hib.key_sptm_ctrr=e.token(0x30)
  e.at(2209);hib.key_xnu_ctrr=e.token(0x30)
  if not hasattr(tree['chosen']['asmb'],'lp-sip0'):e.at(2212);tree['chosen']['asmb'].lp_sip0=b'\x7f'+bytes(7)
  if not hasattr(tree['chosen']['manifest-properties'],'love'):
   e.at(2215);raw=e.lpol_read(*tree['chosen']['boot-object-manifests'].lpol)
   e.at(2218);nr,value,_=der_one(raw)
   e.at(2220);assert nr==0x10
   e.at(2221);assert value[0]=='IM4M'
   e.at(2236);obj=im4m_object(value[2])
   e.at(2238);love=obj['MANB']['MANP']['love']
   e.at(2239);assert love is not None
   e.at(2240);tree['chosen']['manifest-properties'].love=love
  e.at(2242);e.remove_oslog()
  if c['mode']==1:e.at(2250);e.tba.cmdline+=' processor_exit=0 cluster_power=0 -vm_compressor_wk_sw';e.tba.cmdline.strip()
  e.at(2252)
  if c['mode']!=c['tail_input']['mode']:raise MissingInput('allocation/late mode continuity required before BootArgs publication')
  e.write_bootargs(e.guest_base+allocation['image_size'])
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 return e.result(pending)
