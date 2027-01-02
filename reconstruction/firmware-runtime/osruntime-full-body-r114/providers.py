"""One physical store, source-ordered software beat policy; not M4 evidence."""
from state import MissingResource,NeedPolicy

def store_class(physical):
 class WidthStore(physical.PhysicalStore):
  def __init__(self,*,owner,capacity):
   super().__init__()
   if not owner or capacity<4:raise ValueError('explicit owner/capacity')
   self.owner=owner;self.capacity=capacity;self.journal=[];self.contexts=[];self.sessions={};self.writers=();self.live=False;self.poisoned=False
  def admit(self,writers,*,direct_writers_excluded):
   with self.lock:
    if self.live or not writers or direct_writers_excluded is not True:raise ValueError('complete cooperative writer registry/direct-view exclusion')
    self.writers=tuple(writers);self.live=True
  def alias(self,*a,**k):
   if self.live:raise ValueError('mapping transition unsupported')
   return super().alias(*a,**k)
  def reserve(self,*a,**k):
   if self.live:raise ValueError('resource transition unsupported')
   return super().reserve(*a,**k)
  def atomic(self,*a,**k):raise NeedPolicy('atomic transaction not admitted')
  def interval(self,domain,va,width,permission,generation):
   if width not in (1,2,4,8) or va%width:raise ValueError('width/alignment')
   aliases=[a for a in self.aliases if a.domain==domain and a.va<=va and va+width<=a.va+a.length]
   if not aliases or any(a.generation!=generation for a in aliases):raise MissingResource('alias/generation')
   try:
    pas=[self.resolve(domain,va+j,permission) for j in range(width)]
    for pa in pas:self.locate(pa)
   except KeyError as exc:raise MissingResource('mapping/permission/backing') from exc
   if pas!=list(range(pas[0],pas[0]+width)) or pas[0]%width:raise ValueError('physical interval')
   return pas[0]
  def write(self,domain,va,value,actor):
   if not self.live:return super().write(domain,va,value,actor)
   raise NeedPolicy('use typed write gate; untyped writer rejected before effect')
  def typed_write(self,domain,va,value,actor,generation):
   with self.lock:
    if self.poisoned or not self.live or actor not in self.writers:raise NeedPolicy('unadmitted writer')
    if len(self.journal)+2>self.capacity:raise NeedPolicy('journal capacity')
    pa=self.interval(domain,va,len(value),'w',generation)
    self.journal.append(('before-write',va,pa,len(value),actor))
    for session in self.sessions.values():
     m=session.state.global_
     if m.kind==2 and m.pa<pa+len(value) and pa<m.pa+m.size:m.kind=1
    try:super().write(domain,va,value,actor)
    except BaseException:
     self.poisoned=True;self.journal.append(('unknown-write',));raise
    self.journal.append(('committed',))
  def typed_read(self,domain,va,width,actor,generation):
   with self.lock:
    self.interval(domain,va,width,'r',generation)
    try:return super().read(domain,va,width,actor)
    except KeyError as exc:raise MissingResource('unavailable byte') from exc
 return WidthStore

