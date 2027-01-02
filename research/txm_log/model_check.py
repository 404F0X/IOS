"""Call the TXM model diagnostic on the state produced by cold entry."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import subprocess
import tempfile

import cold_check as cold
from cold_check import arm, uc, log, handoff, load, write, LoaderBacking
from monitor_tree_check import tree_input
from sptm_io_defaults_input import _tree


def projected_file(case):
    # The ADT reader expects runtime lengths. Change length markers only on
    # a private copy, keeping the template and both saved actor trees separate.
    source=Path(case['plan']['device_tree_input']['source'])
    data=bytearray(source.read_bytes())
    end,nodes,_,markers=_tree(lambda a,n:bytes(data[a:a+n]),len(data),template=True)
    assert end==len(data) and nodes['/device-tree']['model']==b'iPad16,3\0'
    for marker in markers:
        struct.pack_into('<I',data,marker['offset'],marker['after'])
    return bytes(data),len(markers)


def diagnostic(fn):
    def probe(u,image,state,data,tree):
        s=state.log
        before=s.tickets
        reads=[]
        def observe(m,access,a,n,value,_):
            pos=a-s.dt
            assert 0<=pos and pos+n<=len(tree),(hex(a),n)
            assert bytes(m.mem_read(a,n))==tree[pos:pos+n]
            reads.append((pos,n))
        u.hook_add(uc.UC_HOOK_MEM_READ,observe,begin=s.dt,end=s.dt+s.dt_length-1)
        # Separate constructor-call ABI. Reuse the TXM globals, stores and log
        # backing from 20894, without claiming execution of intervening calls.
        u.reg_write(arm.UC_ARM64_REG_X20,image+0x10428)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        u.emu_start(image+0x1b23c,image+0x1b258,count=50000)
        stop=u.reg_read(arm.UC_ARM64_REG_PC)-image
        assert stop==0x1b258 and u.reg_read(arm.UC_ARM64_REG_SP)==sp,hex(stop)
        kind=log.Y()
        rc=fn(C.byref(s),data,tree,len(tree),C.byref(kind))
        assert rc==0 and bytes(u.mem_read(image+0x1042d,1))==bytes(kind),(rc,kind.value)
        assert bytes(u.mem_read(s.base,len(data)))==bytes(data)
        assert tuple(struct.unpack('<II',u.mem_read(image+0x5c364,8)))==(s.tickets,s.completed)
        records=[]
        for ticket in range(before,s.tickets):
            at=(ticket&255)*128
            records.append(bytes(data[at:at+128]).split(b'\0')[0].decode())
        return dict(identity=kind.value,logs=records,reads=len(reads),
                    highest_exclusive=max(p+n for p,n in reads),stop=hex(stop))
    return probe


def main():
    root=handoff.ROOT
    case=load(root/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,markers=projected_file(case)
    sources={'target':load(root/'phase/target.json.gz'),
             'C':load(root/'C-v1/C.json.gz')['stages'][-1]}
    results={}
    seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp)
        so=Path(tmp)/'model.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                        str(log.HERE/'model.c'),str(log.HERE/'start.c'),'-o',str(so)],check=True)
        model=C.CDLL(str(so)).txm_device_model
        model.argtypes=[C.POINTER(log.State),C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(log.Y)]
        for actor,saved in sources.items():
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=handoff.Phase(case,saved,reader)
                out=results[actor]={}
                for label,tree in [('saved',tree_input(ram)),('file-length-projection',template)]:
                    row,words=cold.run(fn,case,ram,raw,parsed,entries=2048,tree_bytes=tree,
                                       consumer=diagnostic(model))
                    got=row['consumer']
                    assert got['identity']==(1 if label=='saved' else 2)
                    assert len(got['logs'])==(2 if label=='saved' else 1)
                    seen.update(words)
                    out[label]=row
                    print(actor,label,got,flush=True)
    assert results['target']==results['C']
    folder=handoff.LIVE/'txm-model'
    folder.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_MODEL',actors=results,template_length_markers=markers,
                scope='Separate 1b23c diagnostic call on cold output; template is a private projection.',
                words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)})
    write(folder/'checks.json',report)
    print(report['status'],markers,len(seen))


if __name__=='__main__':
    main()
