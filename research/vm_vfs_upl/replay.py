"""Deterministic public-XNU contiguous I/O replay. No kernel execution."""
import json, pathlib, sys, re
ERA='d8b80295118ef25ac3a784134bcf95cd8e88109f'
FIXED='bbb1b6f9e71b8cdde6e5cd6f4841f207dee3d828'
class InputError(ValueError): pass
class ExternalTape:
 def __init__(self, rows): self.rows=iter(rows); self.trace=[]
 def call(self,name,**args):
  try: r=next(self.rows)
  except StopIteration: raise InputError('missing call '+name)
  if r.get('call')!=name: raise InputError(f'expected {name}, received {r}')
  if 'args' in r and r['args']!=args: raise InputError(f'argument mismatch {name}: {args}')
  self.trace.append({'call':name,'args':args,'reply':r})
  return r
 def finish(self):
  if next(self.rows,None) is not None: raise InputError('extra tape calls')
def run(c, adapter=None):
 rev=c.get('profile',ERA); op=c['op']; page=c['page_size']; block=c['device_block']; mask=c['alignment_mask']; vec=c['iov']; off=c['offset']; resid=c['resid']; eof=c['filesize']; cap=c['max_io']; maxv=c['max_vects']
 if op not in ('read','write') or page<=0 or page&(page-1) or block<=0 or block&(block-1) or cap<=0 or cap%block: raise InputError('invalid geometry/op')
 src=(pathlib.Path(__file__).parent/'source'/(rev+'.c')).read_text(); name='cluster_'+op+'_contig'; start=re.search(r'static int\s+'+name+r'\([^;{]+\)\s*\{',src).start(); begin=src.index('{',start); depth=1; end=begin+1
 while depth: depth+=(src[end]=='{')-(src[end]=='}'); end+=1
 body=src[begin:end]; guard='if (!(upl_flags & UPL_PHYS_CONTIG))' in body
 t=adapter if adapter is not None else ExternalTape(c['tape']); acquired=[]; err=0; ae=0; tail=0; paddr=0; idx=0; consumed=0; io_type='contig';next_length=None
 def progress(n):
  nonlocal off,resid,consumed
  if n>resid: raise InputError('uio progress exceeds residual')
  off+=n; resid-=n; consumed+=n
 def align(n):
  r=t.call('cluster_align_phys_io',physical=paddr,size=n,offset=off,op=op); e=r['errno']
  if not e: progress(n)
  return e
 t.call('cluster_syncup',filesize=eof); t.call('lck_mtx_init')
 while True:
  v=vec[idx]; base=v['base']+consumed; size=v['length']-consumed if next_length is None else next_length;next_length=None
  if op=='read': size=min(size,eof-off)
  if size<0: raise InputError('read beyond EOF precondition')
  uoff=base&(page-1); need=uoff+size
  r=t.call('vm_map_get_upl',base=base&~(page-1),size=need,op=op)
  if r['status']!=0: err=22; break
  token=r['token']; acquired.append(token)
  if guard and not r['phys_contig']: err=22; break
  if r['size']<need: err=22; break
  pf=t.call('ubc_upl_pageinfo',token=token)['pfn']; paddr=pf*page+uoff
  while ((off&(block-1)) or size<block) and size:
   n=min(block-(off&(block-1)),size); err=align(n)
   if err: break
   uoff+=n; paddr+=n; size-=n; base+=n
  if err: break
  if base&mask: err=22; break
  tail=size&(block-1); size-=tail
  while size and not err:
   n=min(size,cap); ae=t.call('cluster_iostate_wait',limit='throttle')['io_error']
   if ae: break
   err=t.call('cluster_io',token=token,upl_offset=uoff,offset=off,size=n,op=op)['errno']
   if not err: progress(n); paddr+=n; uoff+=n; size-=n
  if ae: break
  if err==0 and tail==0 and len(acquired)<maxv and (op=='write' or off<eof):
   r=t.call('cluster_io_type',offset=off,resid=resid); err=r['errno']; io_type=r['type']
   if err==0 and io_type=='contig':
    idx+=1; consumed=0;next_length=r.get('length')
    if idx>=len(vec): raise InputError('contig reply without next iov')
    continue
  else: io_type='unknown'
  break
 ae=t.call('cluster_iostate_wait',limit=0)['io_error']
 if ae: err=ae
 t.call('lck_mtx_destroy')
 if err==0 and tail: err=align(tail)
 for token in acquired: t.call('ubc_upl_abort',token=token,flags=0)
 t.finish()
 lines=src[:start].count('\n')+1
 for event in t.trace:
  symbol=event['call']; match=body.find(symbol+'('); event['source_revision']=rev; event['source_line']=src[:begin+match].count('\n')+1 if match>=0 else None
 return {'errno':err,'uio':{'offset':off,'resid':resid},'abort_list':acquired,'trace':t.trace,'source_profile':rev,'source_anchor':f'{name}:{lines}','target_binding':'candidate-string-and-function-start-anchored; source equivalence UNCONFIRMED','unknown_coverage':['real kernel scheduling','UPL producer correctness','target binary function equivalence','cluster_io_type internals (explicit external reply)'],'io_type':io_type}
if __name__=='__main__':
 try: print(json.dumps(run(json.loads(pathlib.Path(sys.argv[1]).read_text())),indent=2))
 except (InputError,KeyError,IndexError) as e: sys.exit('INPUT_ERROR: '+str(e))
