"""Retain ordered ADT reads and public outputs of the TXM startup metadata call."""
from contextlib import closing
import struct
import tempfile

import cold_check as cold
from cold_check import arm,uc,log,load,write,handoff,LoaderBacking
from monitor_ap_input_check import ROOT,exits
from monitor_constructor_input import ROOT as CTOR,ConstructorPhase

OUT=handoff.LIVE/'txm-startup-metadata'
SOURCES={'constructor':CTOR,'handoff':ROOT/'exit'}


def phase(case,name,reader):
    if name=='constructor': return ConstructorPhase(case,'target',reader)
    return exits(case,'target',reader)


def capture(entry,name,root,after=None,install=None):
    case=load(root/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    with closing(LoaderBacking(case['plan'])) as reader:
        ram=phase(case,name,reader)
        desc=ram.images['TrustCache']
        def item(u,boot):
            struct.pack_into('<Q',boot,0x40,0)
            struct.pack_into('<QQ',boot,0x58,ram.boot_va+108,0)
            if install is not None: install(u,ram)
        calls=[]
        def run(u,image,s,data,tree,*extra):
            reads=[]
            def observe(m,kind,a,width,value,ctx):
                pc=m.reg_read(arm.UC_ARM64_REG_PC)-image
                off=a-ram.tree
                assert 0<=off<=len(tree)-width
                assert bytes(m.mem_read(a,width))==tree[off:off+width]
                reads.append((pc,off,width))
            u.hook_add(uc.UC_HOOK_MEM_READ,observe,begin=ram.tree,end=ram.tree+ram.length-1)
            sp=u.reg_read(arm.UC_ARM64_REG_SP)
            u.emu_start(image+0x20894,image+0x1cf9c,count=50000)
            current=u.reg_read(arm.UC_ARM64_REG_PC)-image
            assert current==0x1cf9c
            reg=lambda i:u.reg_read(arm.UC_ARM64_REG_X0+i)
            assert (reg(0),reg(1))==(desc[0],desc[2]*cold.PAGE)
            assert (reg(2),reg(3),reg(8),reg(19))==(0,0x31,sp-0x78,reg(1))
            assert bytes(u.mem_read(s.log.base,len(data)))==bytes(data)
            initial=bytes(u.mem_read(image+0x104c0,40))+bytes(u.mem_read(image+0x5cb90,8))
            if after is not None:
                return after(u,image,s,data,ram,calls,*extra)
            return dict(stop=hex(current),image=image,tree=ram.tree,tree_bytes=len(tree),
                        calls=[reg(i) for i in (0,1,2,3)],initial=initial.hex(),reads=reads,
                        stack_delta=sp-u.reg_read(arm.UC_ARM64_REG_SP))
        row,words=cold.run(entry,case,ram,raw,parsed,entries=2049,used_pages=ram.used,
                           tree_bytes=ram.serialized,shared=ram.shared,input_provider=item,
                           consumer=run,page_calls=calls)
        return dict(target=row['consumer'],startup=row['retired'],unique_words=len(words))


if __name__=='__main__':
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        entry=cold.build(tmp)
        for name,root in SOURCES.items():
            destination=OUT/(name+'.json')
            if destination.exists(): continue
            result=capture(entry,name,root)
            write(destination,result)
            print(name,len(result['target']['reads']),result['target']['instructions'],flush=True)
