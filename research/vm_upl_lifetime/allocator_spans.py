"""Reuse only established allocator instruction coverage reachable from kfree_ext."""
import json
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM

def allocator_spans(artifact_root, base, bounds, read, existing):
    source = artifact_root/'vm-vfs-upl/evidence/target/r26-upl-complete/target-spans.json'
    accepted={int(pc,16):word for pc,word in json.loads(source.read_text()).items()}
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    todo=[base+0x80271b4];seen=set();selected=set()
    while todo:
        entry=todo.pop()
        if entry in seen:continue
        seen.add(entry)
        lo,hi=bounds(entry)
        assert lo==entry and len(seen)<=64
        instructions=list(cs.disasm(read(lo,hi-lo),lo))
        for i in instructions:
            if i.address in accepted:
                assert i.bytes.hex()==accepted[i.address],hex(i.address)
                selected.add(i.address)
                if i.mnemonic in ('b','bl','cbz','cbnz','tbz','tbnz') or i.mnemonic.startswith('b.'):
                    if i.operands[-1].type!=ARM64_OP_IMM:continue
                    dest=i.operands[-1].imm&((1<<64)-1)
                    # Assembly memset/bzero share branch labels across
                    # LC_FUNCTION_STARTS boundaries. Preserve those real edges.
                    if dest in accepted and not lo<=dest<hi:
                        todo.append(bounds(dest)[0])
    selected={pc for pc in selected if not any(lo<=pc<hi for _,lo,hi in existing)}
    chunks=[]
    for pc in sorted(selected):
        if chunks and chunks[-1][2]==pc:
            name,lo,_=chunks[-1];chunks[-1]=(name,lo,pc+4)
        else:chunks.append(('accepted-allocator-window',pc,pc+4))
    return chunks,dict(source=str(source),reachable_entries=[hex(p) for p in sorted(seen)],
                       added_words=len(selected),windows=len(chunks))
