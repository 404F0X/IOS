"""Finite DMB ISHLD provider for synchronous Normal-memory Bus execution.

The caller explicitly admits one serial PE with no asynchronous memory or
device accesses. Each guest read is tracked through its actual Bus call;
the barrier rejects an active/faulted read and establishes a completed-read
watermark before allowing following guest loads/stores. Original words run
unchanged in Unicorn; its hook also checks this same finite contract.
"""
B=0xfffffe0000000000
PC=B+0x810c638;WORD=0xd50339bf

def track_reads(bus):
 original=bus.read;state=dict(pending=[],faults=[],completed_beats=0,barriers=[])
 def read(address,width):
  request=(bus.pc,address,width);state['pending'].append(request)
  first=len(bus.log)
  try:
   result=original(address,width)
   state['completed_beats']+=sum(v[0]=='r' for v in bus.log[first:])
   return result
  except BaseException:
   state['faults'].append(request);raise
  finally:state['pending'].pop()
 bus.read=read;return state

def architecture(base,bus,base_type):
 state=track_reads(bus)
 class Ordered(base_type):
  def __init__(self):
   super().__init__(base.pac,base.registers);self.read_completion=state
   self.profile=dict(complete=True,pe_count=1,memory='Normal',read_contract='synchronous-return',asynchronous_requests=[])
  def operation(self,pc,word,a,b):
   if (pc,word)!=(PC,WORD):return super().operation(pc,word,a,b)
   if a or b or self.profile!=dict(complete=True,pe_count=1,memory='Normal',read_contract='synchronous-return',asynchronous_requests=[]) or bus.physical is not None:
    raise KeyError('unprovided complete Normal-memory DMB scope')
   if state['pending'] or state['faults'] or bus.atomic_locked:
    raise KeyError('incomplete reads at DMB ISHLD')
   if bus.code[pc]!=WORD.to_bytes(4,'little'):raise KeyError('changed DMB word')
   state['barriers'].append(dict(pc=hex(pc),completed_read_beats=state['completed_beats']))
   return 0
 return Ordered()

def original_type(base_type):
 class Original(base_type):
  def hook(self,u,pc,size,ctx):
   if pc==PC and pc not in self.boundaries:
    self.arch.operation(pc,WORD,0,0)
   return super().hook(u,pc,size,ctx)
 return Original
