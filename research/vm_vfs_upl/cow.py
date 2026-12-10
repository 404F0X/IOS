"""d8 vm_object_shadow allocation primitive. Does not fault/copy page contents."""
from producer import UnsupportedState
class ShadowState:
 def __init__(self,state,page=16384):self.state=state;self.page=page
 def shadow(self,object_id,offset,length,always_shadow=False):
  source=self.state['objects'][object_id]
  if source['copy_strategy']!='symmetric':raise UnsupportedState('shadow requires COPY_SYMMETRIC')
  backing=self.state['objects'].get(source.get('shadow'))
  if self.state.get('vm_object_shadow_check',True) and source['size']==length and source['refs']==1 and not always_shadow and (backing is None or not backing.get('copy')):
   source['shadowed']=False
   return {'created':False,'object':object_id,'offset':offset}
  adjustment=offset%self.page;size=(length+adjustment+self.page-1)&~(self.page-1)
  serial=self.state.get('shadow_serial',0);name=f'shadow-{serial}'
  if name in self.state['objects']:raise ValueError('shadow object id collision')
  self.state['shadow_serial']=serial+1
  # vm_object_allocate defaults are explicit; no resident page content is copied here.
  self.state['objects'][name]={'size':size,'refs':1,'activity':0,'shadow':object_id,'shadow_offset':offset-adjustment,'pages':{},'copy_strategy':'symmetric','true_share':False,'phys_contiguous':False,'private':False,'internal':True,'paging_offset':0}
  return {'created':True,'object':name,'offset':adjustment}

class ResidentFault:
 """Finite d8 vm_fault_page WRITE-to-shadow branch; no pager/retry emulation."""
 def __init__(self,state,physical,page=16384):self.state=state;self.physical=physical;self.page=page
 def write_fault(self,top_id,offset):
  objects=self.state['objects'];top=objects[top_id]
  if str(offset) in top['pages']:return top['pages'][str(offset)]
  backing_id=top.get('shadow')
  if backing_id is None:raise UnsupportedState('zero-fill/pager fault outside resident shadow branch')
  backing=objects[backing_id]
  source_offset=offset+top['shadow_offset'];source=backing['pages'].get(str(source_offset));seen={top_id}
  while source is None and backing.get('shadow'):
   if backing_id in seen:raise UnsupportedState('cyclic shadow chain')
   seen.add(backing_id);source_offset+=backing.get('shadow_offset',0);backing_id=backing['shadow'];backing=objects[backing_id];source=backing['pages'].get(str(source_offset))
  if any(backing.get(k) for k in ['pager','copy','named','phys_contiguous']):raise UnsupportedState('pager/copy/named backing')
  if source is None or any(source.get(k) for k in ['busy','absent','fictitious','cleaning','clustered','pmapped']):raise UnsupportedState('nonordinary source page fault')
  pool=self.state.get('free_pfns',[])
  if not pool:raise UnsupportedState('vm_fault_page MEMORY_SHORTAGE -> vm_page_wait continuation required')
  oldbase=source['pfn']*self.page
  if any(oldbase+i not in self.physical for i in range(self.page)):raise UnsupportedState('source physical page data unavailable')
  pfn=pool[0]
  if any(p.get('pfn')==pfn for o in objects.values() for p in o.get('pages',{}).values()):raise ValueError('allocator PFN already owned')
  pool.pop(0)
  # vm_fault.c:2153,2210-2225: copy then replace placeholder with DIRTY top-owned page.
  newbase=pfn*self.page
  for i in range(self.page):self.physical[newbase+i]=self.physical[oldbase+i]
  page={'pfn':pfn,'owner':top_id,'wire':0,'dirty':True,'reference':False,'busy':False}
  top['pages'][str(offset)]=page
  self.state.setdefault('cow_events',[]).append({'call':'vm_page_copy','source_pfn':source['pfn'],'destination_pfn':pfn,'top':top_id,'offset':offset,'source_line':2153})
  ResidentChain(self.state,self.page).collapse(top_id)
  return page

class ResidentChain:
 """Pagerless ordinary resident subset of d8 collapse; no pager defaults."""
 def __init__(self,state,page=16384):self.state=state;self.page=page
 def validate(self,object_id):
  seen=set();objects=self.state['objects']
  while object_id is not None:
   if object_id in seen:raise UnsupportedState('cyclic shadow chain')
   seen.add(object_id);o=objects[object_id]
   if o['refs']<1 or not o.get('internal',True) or any(o.get(k) for k in ['pager','pager_created','copy','named','phys_contiguous','code_signed','paging_in_progress','activity','purgable','donate','pageout','shadow_severed']):raise UnsupportedState('nonordinary resident chain')
   if any(any(p.get(k) for k in ['busy','absent','fictitious','cleaning','clustered','pmapped','wire']) for p in o.get('pages',{}).values()):raise UnsupportedState('nonordinary resident chain page')
   object_id=o.get('shadow')
 def collapse(self,object_id):
  objects=self.state['objects'];o=objects[object_id]
  while o.get('shadow'):
   backing_id=o['shadow'];b=objects[backing_id];delta=o.get('shadow_offset',0)
   if b['refs']==1:self.do_collapse(object_id)
   else:
    dependent=any(0<=int(a)-delta<o['size'] and str(int(a)-delta) not in o['pages'] for a in b['pages'])
    if dependent:
     self.collapse(backing_id);return
    o['shadow']=b.get('shadow');o['shadow_offset']=delta+b.get('shadow_offset',0) if o['shadow'] else 0
    if o['shadow']:objects[o['shadow']]['refs']+=1
    b['refs']-=1
    self.state.setdefault('cow_events',[]).append({'call':'vm_object_do_bypass','source_line':4644,'backing':backing_id})
 def do_collapse(self,object_id):
  objects=self.state['objects'];o=objects[object_id];backing_id=o['shadow'];b=objects[backing_id];delta=o.get('shadow_offset',0)
  assert b['refs']==1
  # Original vm_object_do_collapse:4483-4530: rename, never page-copy.
  for address,p in list(b['pages'].items()):
   offset=int(address)-delta
   if 0<=offset<o['size'] and str(offset) not in o['pages']:
    o['pages'][str(offset)]=p;p['owner']=object_id
   else:self.state.setdefault('free_pfns',[]).append(p['pfn'])
   del b['pages'][address]
  o['shadow']=b.get('shadow');o['shadow_offset']=delta+b.get('shadow_offset',0) if o['shadow'] else 0
  del objects[backing_id]
  self.state.setdefault('cow_events',[]).append({'call':'vm_object_do_collapse','source_line':4459,'backing':backing_id})
