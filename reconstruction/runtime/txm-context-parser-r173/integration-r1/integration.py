"""Same-memory/Frame parser-evaluator dispatch; no PAC or stack fabrication."""
import pathlib,json,importlib.util
import adapter
R=pathlib.Path(__file__).resolve().parent
A=R.parents[1]/'txm-entitlements-evaluator-r174'
spec=importlib.util.spec_from_file_location('r174_shared',A/'adapter.py');a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
def run(bus,arch,frame,return_pc,*,entry=adapter.ENTRY,max_handoffs=64):
 owners=[]
 for root in (R,A):
  owners.append({int(word[0],16) for fun in json.loads((root/'source-receipt.json').read_text())['functions'] for word in fun['words']})
 frame.pc=entry;trace=[]
 for _ in range(max_handoffs):
  if frame.pc==return_pc:return {'returned':True,'trace':trace,'pc':frame.pc}
  index=0 if frame.pc in owners[0] else 1 if frame.pc in owners[1] else None
  if index is None:return {'returned':False,'trace':trace,'pc':frame.pc,'requires':'unimplemented target PC'}
  fn=adapter.run_parser if index==0 else a.evaluate
  shared=frame if index==0 else a.Frame.from_buffer(frame)
  boundary=return_pc if index==0 else adapter.B+0x50fcc
  r=fn(bus,arch,shared,boundary,entry=frame.pc)
  trace.append({'owner':'B' if index==0 else 'A','pc':hex(frame.pc),'stop':r['stop']})
  if frame.error not in (0,2):return {'returned':False,'trace':trace,'pc':frame.pc,'requires':'actual architecture or target memory/service'}
 return {'returned':False,'trace':trace,'pc':frame.pc,'requires':'handoff limit reached'}
