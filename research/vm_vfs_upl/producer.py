"""Finite resident/contiguous object producer, d8b8029 source-derived."""
import copy,json,sys,pathlib
class UnsupportedState(RuntimeError):pass
class LifecycleError(RuntimeError):pass
class KernelStateAdapter:
 def __init__(self,state):
  self.state=copy.deepcopy(state);self.page=state.get('page_size',16384);self.upls={};self.trace=[];self.serial=0;self.io_issued=0;self.io_completed=0;self.io_error=0;self.pending=[];self.device=bytearray.fromhex(state.get('device_hex',''));self.physical={int(k):v for k,v in state.get('physical_bytes',{}).items()}
 def lookup(self,address):
  return next((e for e in self.state['entries'] if e['start']<=address<e['end']),None)
 def query(self,address,size=None):
  from submap import MapResolver
  resolver=MapResolver(self.state,self.page);return resolver.resolve(address,(1<<63) if size is None else size,query=True)
 def get_upl(self,address,size,op='read',flags=(),force_data_sync=False):
  flags=set(flags)-{'NOZEROFILL'}
  if flags-{'QUERY_OBJECT_TYPE'}:raise UnsupportedState('unsupported explicit UPL control flags')
  if force_data_sync:raise UnsupportedState('FORCE_DATA_SYNC needs pager synchronization')
  if 'QUERY_OBJECT_TYPE' in flags:
   return self.query(address,size)
  return self.acquire(address,size,op)
 def io_type(self,base,length,min_length=0,max_request=2147483647,map_page_size=None):
  if length==0:return {'errno':0,'type':'unknown','length':0}
  n=min(length,max_request);r=self.get_upl(base&~(self.page-1),n,flags=['QUERY_OBJECT_TYPE'])
  n=r['size'];kind='contig' if r.get('phys_contig',False) else ('direct' if length>=min_length else 'copy')
  if kind=='direct' and (map_page_size or self.page)<self.page:kind='copy'
  return {'errno':14 if r['status'] or n==0 else 0,'type':kind,'length':n}
 def acquire(self,address,size,op):
  from submap import MapResolver
  resolver=MapResolver(self.state,self.page)
  try:return resolver.resolve(address,size,acquire=lambda found:self._acquire_entry(found['entry'],found['address'],found['size'],op,found['always_shadow']))
  finally:self.state.setdefault('map_events',[]).extend(resolver.events)
 def _acquire_entry(self,e,address,size,op,always_shadow=False):
  if op not in ('read','write'):raise UnsupportedState('operation')
  if op=='read' and not e['protection']&2:return {'status':2}
  o=self.state['objects'][e['object']]
  if e.get('needs_copy'):
   from cow import ShadowState,ResidentChain
   if op=='write' and not e['protection']&1:return {'status':5}
   if o['copy_strategy']!='symmetric':raise UnsupportedState('COW requires symmetric source')
   ResidentChain(self.state,self.page).validate(e['object'])
   o['shadowed']=True
   result=ShadowState(self.state,self.page).shadow(e['object'],e['object_offset'],e['end']-e['start'],always_shadow)
   e['object']=result['object'];e['object_offset']=result['offset'];e['needs_copy']=False
   o=self.state['objects'][e['object']];o['cow_finite']=True
   if result['created']:e['use_pmap']=True
   self.state.setdefault('cow_events',[]).append({'call':'vm_object_shadow','source_line':14662,'object':e['object'],'initial_pages':[] if result['created'] else list(o['pages']),'created':result['created']})
  if any(o.get(k) for k in ['pager','code_signed','copy','kernel','compressor']) or (o.get('shadow') and not o.get('cow_finite')) or e.get('submap') or e.get('needs_copy'):raise UnsupportedState('COW/submap/shadow/pager/special object')
  size=min(size,e['end']-address);offset=address-e['start']+e['object_offset']
  if size<=0 or offset%self.page:raise UnsupportedState('empty or unaligned object offset')
  pages=[]
  if not o['phys_contiguous']:
   o['true_share']=True
   if o['copy_strategy']=='symmetric':o['copy_strategy']='delay'
   for a in range(offset,offset+size,self.page):
    p=o.get('pages',{}).get(str(a))
    if p is None and o.get('cow_finite'):
     from cow import ResidentFault
     try:p=ResidentFault(self.state,self.physical,self.page).write_fault(e['object'],a)
     except UnsupportedState as error:
      for q in pages:q['wire']-=1
      self.state.setdefault('continuations',[]).append({'object':e['object'],'offset':a,'reason':str(error),'boundary':'vm_pageout.c:9589 vm_page_wait / finite host unwind; not completed kernel request'})
      raise
    if p is None or p.get('busy') or p.get('absent') or p.get('fictitious'):
     # No simulated pager/fault result. Roll back wiring while preserving source side effects.
     for q in pages:q['wire']-=1
     raise UnsupportedState('nonresident/busy page; prior dirty/reference retained, wiring rolled back')
    p['wire']=p.get('wire',0)+1;p['reference']=True
    if op=='read':p['dirty']=True
    pages.append(p)
   o['true_share']=True
   if o['copy_strategy']=='symmetric':o['copy_strategy']='delay'
  o['refs']+=1;o['activity']+=1;self.serial+=1;t=self.serial
  info=([{'pfn':(offset+o.get('shadow_offset',0))//self.page,'device':True}] if o['phys_contiguous'] else [{'pfn':p['pfn'],'device':False,'dirty':p.get('dirty',False)} for p in pages])
  self.upls[t]={'object':e['object'],'original_offset':offset,'offset':offset+o.get('paging_offset',0),'size':size,'pageinfo':info,'lite_bitmap':list(range(len(pages))),'pages':pages,'lifecycle':'active'}
  return {'status':0,'token':t,'size':size,'phys_contig':o['phys_contiguous'],'dev_memory':o.get('private',False),'internal_count':0}
 def active(self,token):
  u=self.upls.get(token)
  if u is None or u['lifecycle']!='active':raise LifecycleError('invalid/released UPL')
  return u
 def pageinfo(self,token):return copy.deepcopy(self.active(token)['pageinfo'])
 def abort(self,token):
  u=self.active(token);o=self.state['objects'][u['object']]
  for p in u['pages']:p['wire']-=1
  o['refs']-=1;o['activity']-=1;u['lifecycle']='released'
 def transfer(self,offset,physical,size,op):
  if offset<0 or offset+size>len(self.device):raise UnsupportedState('I/O outside allocated device extent')
  if op=='read':
   for i in range(size):self.physical[physical+i]=self.device[offset+i]
  else:
   if any(physical+i not in self.physical for i in range(size)):raise UnsupportedState('unbacked physical bytes')
   self.device[offset:offset+size]=bytes(self.physical[physical+i] for i in range(size))
 def complete(self,limit):
  while self.io_issued-self.io_completed>limit:
   if not self.pending:raise LifecycleError('outstanding I/O without completion')
   job=self.pending.pop(0);self.active(job['token'])
   events=self.state.get('device_events',[])
   if not events:raise UnsupportedState('missing hardware completion event')
   event=events.pop(0)
   if event['request_id']!=job['request_id'] or not 0<=event['transferred']<=job['size']:raise LifecycleError('duplicate/out-of-order/out-of-range completion')
   error=event['errno'] or (5 if event['transferred']!=job['size'] else 0)
   if event['transferred']:self.transfer(job['offset'],job['physical'],event['transferred'],job['op'])
   if not self.io_error and error:self.io_error=error
   self.io_completed+=job['size']
 def discard_prepared(self,buffers,error):
  # vfs_cluster.c:2038-2063: only unsubmitted transaction buffers are undone.
  if any(b.get('submitted') for b in buffers):raise LifecycleError('cannot roll back submitted buffer')
  amount=sum(b['size'] for b in buffers)
  if self.io_issued-self.io_completed<amount:raise LifecycleError('prepared accounting underflow')
  self.io_issued-=amount
  if not self.io_error:self.io_error=error
  self.state.setdefault('freed_prepared',[]).extend(copy.deepcopy(buffers))
 def call(self,name,**args):
  if name=='vm_map_get_upl':r=self.get_upl(args['base'],args['size'],args['op'])
  elif name=='ubc_upl_pageinfo':r={'pfn':self.pageinfo(args['token'])[0]['pfn']}
  elif name=='ubc_upl_abort':self.abort(args['token']);r={}
  elif name=='cluster_syncup':
   if self.state.get('wbp_pending') is None:raise UnsupportedState('explicit wbp_pending required')
   if self.state['wbp_pending']!=0:raise UnsupportedState('dirty writebehind synchronization')
   r={}
  elif name=='lck_mtx_init':r={}
  elif name=='lck_mtx_destroy':
   if self.io_issued!=self.io_completed:raise LifecycleError('destroy before completion')
   r={}
  elif name=='cluster_iostate_wait':self.complete(8192 if args['limit']=='throttle' else args['limit']);r={'io_error':self.io_error}
  elif name=='cluster_io':
   u=self.active(args['token']);off=args['upl_offset'];n=args['size']
   if off+n>u['size']:raise UnsupportedState('UPL I/O range')
   info=u['pageinfo'];phys=info[0]['pfn']*self.page+off
   if len(info)>1 and any(p['pfn']!=info[0]['pfn']+i for i,p in enumerate(info)):raise UnsupportedState('noncontiguous DMA mapping')
   limit=self.state.get('mount_max_io',self.page)&~(self.page-1);limit=limit or self.page
   done=0;prepare_error=0
   while done<n:
    chunk=min(n-done,limit)
    extents=self.state.get('extents',[{'start':0,'end':len(self.device)}]);extent=next((e for e in extents if e['start']<=args['offset']+done<e['end']),None)
    if extent is None:raise UnsupportedState('unallocated extent/hole')
    if extent.get('mapping_error'):
     prepare_error=extent['mapping_error'];self.discard_prepared([],prepare_error);break
    chunk=min(chunk,extent['end']-args['offset']-done)
    if chunk<=0:raise UnsupportedState('zero blockmap length')
    rid=self.state.setdefault('next_request_id',0);self.state['next_request_id']=rid+1
    self.pending.append({'request_id':rid,'token':args['token'],'offset':args['offset']+done,'physical':phys+done,'size':chunk,'op':args['op']});self.io_issued+=chunk;done+=chunk
   r={'errno':prepare_error}
  elif name=='cluster_align_phys_io':
   off=args['offset'];pageoff=off%self.page;pagebase=off-pageoff;n=args['size'];phys=args['physical'];op=args['op']
   if pageoff+n>self.page:raise UnsupportedState('align crosses cache page')
   if not self.state.get('cache_upl_available',True):
    r={'errno':22};self.trace.append({'call':name,'args':args,'reply':r,'source_anchor':'vfs_cluster.c:6633-6635'});return r
   cache=self.state.setdefault('ubc_pages',{});key=str(pagebase);entry=cache.get(key);did_read=entry is None
   if entry is None:
    events=self.state.get('device_events',[])
    if not events:raise UnsupportedState('missing cache read completion')
    ev=events.pop(0);rid=self.state.setdefault('next_request_id',0);self.state['next_request_id']=rid+1
    if ev['request_id']!=rid or not 0<=ev['transferred']<=self.page:raise LifecycleError('invalid cache completion')
    error=ev['errno'] or (5 if ev['transferred']!=self.page else 0)
    if error:r={'errno':error}
    else:
     if pagebase+self.page>len(self.device):raise UnsupportedState('cache page outside allocated device')
     entry={'hex':self.device[pagebase:pagebase+self.page].hex(),'dirty':False};cache[key]=entry;r={'errno':0}
   else:r={'errno':0}
   if r['errno']:
    self.state.setdefault('cache_releases',[]).append({'offset':pagebase,'flags':['DUMP_PAGES','FREE_ON_EMPTY'],'source_anchor':'vfs_cluster.c:6646-6649'});cache.pop(key,None)
    self.trace.append({'call':name,'args':args,'reply':r,'source_anchor':'vfs_cluster.c:6646-6649'});return r
   if not r['errno']:
    data=bytearray.fromhex(entry['hex'])
    if op=='read':
     for i in range(n):self.physical[phys+i]=data[pageoff+i]
    else:
     if any(phys+i not in self.physical for i in range(n)):raise UnsupportedState('unbacked align physical memory')
     data[pageoff:pageoff+n]=bytes(self.physical[phys+i] for i in range(n));entry['dirty']=True
    if op=='write' or entry['dirty']:
     events=self.state.get('device_events',[])
     if not events:raise UnsupportedState('missing cache write completion')
     ev=events.pop(0);rid=self.state.setdefault('next_request_id',0);self.state['next_request_id']=rid+1
     if ev['request_id']!=rid or not 0<=ev['transferred']<=self.page:raise LifecycleError('invalid cache completion')
     r['errno']=ev['errno'] or (5 if ev['transferred']!=self.page else 0)
     self.device[pagebase:pagebase+ev['transferred']]=data[:ev['transferred']]
     if not r['errno']:entry['dirty']=False
    entry['hex']=data.hex()
   self.state.setdefault('cache_releases',[]).append({'offset':pagebase,'flags':['FREE_ON_EMPTY'] if did_read else ['FREE_ON_EMPTY','DUMP_PAGES']})
   if not did_read or r['errno']:cache.pop(key,None)
  elif name=='cluster_io_type':
   if not hasattr(self,'scenario'):raise UnsupportedState('bind scenario for uio classification')
   consumed=args['offset']-self.scenario['offset'];base=0;length=0
   for v in self.scenario['iov']:
    if consumed<v['length']:base=v['base']+consumed;length=v['length']-consumed;break
    consumed-=v['length']
   r=self.io_type(base,length)
  else:raise UnsupportedState('unimplemented external kernel service: '+name)
  self.trace.append({'call':name,'args':args,'reply':r,'source_revision':'d8b80295118ef25ac3a784134bcf95cd8e88109f'})
  return r
 def finish(self):
  if any(u['lifecycle']=='active' for u in self.upls.values()):raise LifecycleError('live UPL remains')
if __name__=='__main__':
 c=json.loads(pathlib.Path(sys.argv[1]).read_text());a=KernelStateAdapter(c['state']);out=[]
 for action in c['actions']:
  method=action['method'];out.append(getattr(a,method)(**action.get('args',{})))
 print(json.dumps({'results':out,'state':a.state,'upls':a.upls},indent=2))
