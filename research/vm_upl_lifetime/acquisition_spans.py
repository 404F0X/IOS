"""Complete acquisition functions and existing target dependency windows.

All windows are reread from the immutable target image. Historical words are
an index of available local implementations, never an instruction substitute.
"""
import json

def acquisition_spans(P,B,bounds,read,existing):
    selected={};complete=[]
    for entry in (B+0x80fb0a4,B+0x80fbb78):
        lo,hi=bounds(entry)
        assert lo==entry
        complete.append(dict(entry=hex(lo),end=hex(hi),words=(hi-lo)//4))
        selected.update({pc:read(pc,4).hex() for pc in range(lo,hi,4)})
    source=P/'vm-vfs-upl/evidence/target/r26-upl-complete/target-spans.json'
    for addr,word in json.loads(source.read_text()).items():
        pc=int(addr,16)
        assert read(pc,4).hex()==word,addr
        selected[pc]=word
    selected={pc:w for pc,w in selected.items() if not any(lo<=pc<hi for _,lo,hi in existing)}
    spans=[]
    for pc in sorted(selected):
        if spans and spans[-1][2]==pc:
            name,lo,_=spans[-1];spans[-1]=(name,lo,pc+4)
        else:spans.append(('acquisition-and-reused-target-window',pc,pc+4))
    return spans,dict(source=str(source),added_words=len(selected),windows=len(spans),
                      complete_functions=complete)
