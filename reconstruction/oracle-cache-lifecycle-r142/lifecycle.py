"""Fixed oracle resources only; no native imports or private release APIs."""
import gc,weakref
CACHE_BYTES=64*1024*1024
class Lifecycle:
 def __init__(self):self.receipts=[]
 def invoke(self,fn,*args):
  scope=Scope();primary=None;result=None
  try:result=fn(*args,scope)
  except BaseException as exc:primary=exc
  secondary=scope.cleanup();refs=scope.refs;created=len(refs);removed=scope.removed
  del scope
  gc.collect()
  collected=sum(r() is None for r in refs)
  receipt=dict(requested_cache_bytes=CACHE_BYTES,engines_created=created,hooks_removed=removed,python_engines_collected=collected,native_close_observed=False)
  self.receipts.append(receipt)
  if primary is not None:
   if secondary:primary.add_note('oracle cleanup secondary: '+repr(secondary))
   raise primary
  if secondary:raise RuntimeError('oracle cleanup failure: '+repr(secondary))
  if collected!=created:raise RuntimeError('oracle Python engine retained: '+repr(receipt))
  return result
 def summary(self):
  return dict(requested_cache_bytes=CACHE_BYTES,engines_created=sum(r['engines_created'] for r in self.receipts),hooks_removed=sum(r['hooks_removed'] for r in self.receipts),python_engines_collected=sum(r['python_engines_collected'] for r in self.receipts),native_close_observed=False)
class Scope:
 def __init__(self):self.engines=[];self.refs=[];self.hooks=[];self.removed=0
 def create(self,U,arch,mode):
  u=U.Uc(arch,mode);self.engines.append(u);self.refs.append(weakref.ref(u))
  u.ctl_set_tcg_buffer_size(CACHE_BYTES)
  return u
 def hook(self,u,*args):
  h=u.hook_add(*args);self.hooks.append((u,h));return h
 def cleanup(self):
  errors=[]
  for u,h in self.hooks:
   try:u.hook_del(h);self.removed+=1
   except BaseException as exc:errors.append(type(exc).__name__+':'+str(exc))
  self.hooks.clear();self.engines.clear()
  return errors
