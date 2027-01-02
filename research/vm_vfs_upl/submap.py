"""d8 vm_map_create_upl finite map traversal (6695-6730,6992-7012,7150)."""
from producer import UnsupportedState
class InvalidMap(ValueError):pass
class MapResolver:
 def __init__(self,state,page_size):self.state=state;self.page=page_size;self.events=[]
 def resolve(self,address,size,query=False,acquire=None):
  maps=self.state.get('maps',{});root=self.state.get('root_map');current=root;held=None;seen=set()
  try:
   while True:
    if current in seen:raise InvalidMap('cyclic map traversal')
    seen.add(current)
    m={'entries':self.state['entries'],'page_size':self.page} if current is None else maps[current]
    e=next((e for e in m['entries'] if e['start']<=address<e['end']),None)
    if e is None:return {'status':5,'size':size}
    if ('object' in e)==('submap' in e):raise InvalidMap('entry must name exactly one object or submap')
    size=min(size,e['end']-address)
    if query:
     if 'submap' in e:return {'status':0,'size':size,'phys_contig':False,'dev_memory':False}
     o=self.state['objects'][e['object']]
     return {'status':0,'size':size,'phys_contig':o['phys_contiguous'],'dev_memory':o.get('private',False)}
    if m.get('page_size',self.page)!=self.page or (e.get('needs_copy') and ('submap' in e or held is not None)) or e.get('protection',0)&4:raise UnsupportedState('different page size/COW/EXEC acquisition')
    if 'submap' not in e:
     result={'status':0,'size':size,'entry':e,'address':address,'object_offset':address-e['start']+e['object_offset'],'always_shadow':m.get('mapped_in_other_pmaps',False)}
     return acquire(result) if acquire is not None else result
    child=e['submap']
    if child not in maps:raise InvalidMap('unknown child map')
    maps[child]['refs']+=1;self.events.append({'call':'vm_map_reference','map':child,'source_line':6999})
    if held is not None:maps[held]['refs']-=1;self.events.append({'call':'vm_map_deallocate','map':held,'source_line':7007})
    held=child;current=child;address=e['object_offset']+(address-e['start'])
  finally:
   if held is not None:maps[held]['refs']-=1;self.events.append({'call':'vm_map_deallocate','map':held,'source_line':7152})
