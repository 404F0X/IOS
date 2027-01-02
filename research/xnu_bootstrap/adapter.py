"""Source-only entry/consumer joins; callers own every memory and arch input."""
from pathlib import Path
import importlib.util,json,ctypes,functools
R=Path(__file__).resolve().parent; B=0xfffffe0000000000
@functools.lru_cache(maxsize=4)
def load_abi(artifact_root):
 f=Path(artifact_root).resolve()/'reconstruction/firmware-runtime'
 spec=importlib.util.spec_from_file_location('bootstrap_r182',f/'bootstrap-thread-state-r182/locator-repair-r1/adapter.py')
 abi=importlib.util.module_from_spec(spec);spec.loader.exec_module(abi)
 return abi
ENTRY=B+0xa8c4088
def run(bus,arch,frame,return_pc,*,artifact_root,entry=None,extra_maps=()):
 """Resume at frame.pc unless an entry is explicitly supplied.

 ENTRY is the three-instruction handoff suffix, requiring genuine X26/X27
 prestate after a8c4084. No automatic jump past an unknown instruction, qsort,
 earlier initializer, missing authentication, or missing boot operation.
 """
 abi=load_abi(str(Path(artifact_root).resolve()));F=Path(artifact_root).resolve()/'reconstruction/firmware-runtime'
 paths=(R,*(Path(p) for p in extra_maps),F/'bootstrap-thread-state-r182/locator-repair-r1',F/'kalloc-zone-format-r181',F/'iolib-view-state-r177',F/'iolib-group-producer-r176',F/'apfs-vnode-pagein-r77',F/'oskext-initialize-r171')
 shared=abi.Frame.from_buffer(frame);assert ctypes.addressof(shared)==ctypes.addressof(frame)
 maps=[];allcode=dict(bus.code)
 for path in paths:
  words={int(w[0],16):bytes.fromhex(w[1]) for f in json.loads((path/'source-receipt.json').read_text())['functions'] for w in f['words']}
  for pc,word in words.items():
   if pc in allcode:assert allcode[pc]==word,hex(pc)
  engine=abi.Native(bus,arch,shared,path/'map.so');maps.append((path,words,engine));allcode.update(words)
 bus.code=allcode
 if entry is not None:shared.pc=entry
 handoffs=[]
 for _ in range(256):
  if shared.pc==return_pc:return dict(stop=None,returned=True,handoffs=handoffs)
  chosen=next((m for m in maps if shared.pc in m[1]),None)
  if chosen is None:return dict(stop=('unimplemented_local_pc',shared.pc),returned=False,handoffs=handoffs)
  path,words,engine=chosen;start=shared.pc;stop=engine.run(return_pc)
  handoffs.append(dict(map=path.name,entry=hex(start),exit=hex(shared.pc),error=int(shared.error),detail=hex(shared.detail),stop=stop,sp=hex(shared.sp),lr=hex(shared.x[30])))
  if stop is not None and shared.error==2:continue
  if stop is None and shared.pc==return_pc:return dict(stop=None,returned=True,handoffs=handoffs)
  return dict(stop=stop or ('existing_map_special_stop',shared.pc),returned=False,handoffs=handoffs)
 return dict(stop=('handoff_budget',shared.pc),returned=False,handoffs=handoffs)
