"""Keep the shared word at ten and continue a single-record TXM caller."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U, arm, uc, log, load, write, handoff, LoaderBacking
from records_check import Records, STACKS, late_phase, shared, tree_input, load_topology


class Range(C.Structure):
    _fields_=[('initial',U*5),('backing',U),('physical',U),('bytes',U),
              ('rounded',U),('property_offset',U)]


def continuation(fn,descriptor,after=None):
    def consume(u,image,s,data,tree):
        assert u.reg_read(arm.UC_ARM64_REG_PC)==image+0x20894
        assert struct.unpack_from('<I',bytes(s.config),0x88)[0]==10
        assert struct.unpack('<I',u.mem_read(image+0x12588,4))[0]==10
        output=Range()
        rc=fn(C.byref(s),image,tree,len(tree),C.byref(output))
        assert rc==0,rc
        assert (output.physical,output.rounded)==(descriptor[0],descriptor[1]*cold.PAGE)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        reads=[]
        def observe(m,op,address,n,v,_):
            pos=address-s.log.dt
            assert 0<=pos<=len(tree)-n
            assert bytes(m.mem_read(address,n))==tree[pos:pos+n]
            reads.append((pos,n))
        u.hook_add(uc.UC_HOOK_MEM_READ,observe,begin=s.log.dt,end=s.log.dt+s.log.dt_length-1)
        try:
            u.emu_start(image+0x20894,image+0x1cf9c,count=80000)
        except uc.UcError as e:
            raise RuntimeError(hex(u.reg_read(arm.UC_ARM64_REG_PC)-image)) from e
        stop=u.reg_read(arm.UC_ARM64_REG_PC)-image
        assert stop==0x1cf9c,hex(stop)
        reg=lambda i:u.reg_read(arm.UC_ARM64_REG_X0+i)
        assert u.reg_read(arm.UC_ARM64_REG_SP)==sp-0xa0
        assert [reg(i) for i in (0,1,2,3,8,19)]==[output.physical,output.rounded,0,0x31,sp-0x78,output.rounded]
        assert bytes(u.mem_read(image+0x104c0,40))==bytes(output.initial)
        assert bytes(u.mem_read(image+0x5cb90,8))==struct.pack('<Q',output.backing)
        assert bytes(u.mem_read(s.log.base,len(data)))==bytes(data)
        off=output.property_offset
        assert reads[-2:]==[(off+8,8),(off,8)],reads[-4:]
        result=dict(stop=hex(stop),tree_bytes=len(tree),reads=len(reads),property_offset=off,
                    property_bytes=output.bytes,descriptor_pages=descriptor[1],
                    range_bytes=output.rounded,descriptor_match=True,state_bytes=48,imported_word=10,
                    records=struct.unpack('<I',u.mem_read(log.BOOT+8,4))[0])
        if after is not None:
            result['following']=after(u,image,s,data,output)
        return result
    return consume


def main():
    case=load(handoff.ROOT/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    base=case['barrier_image_base']
    used=load(STACKS/'C-v1/checks.json')['pool_used_after']
    desc=load(handoff.ROOT.parent/'C-v1/descriptor-products.json')
    item,=[r for r in desc['rows'] if r['name']=='TrustCache']
    outputs={}
    seen=set()
    publishers={}
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('records.c','boot_range.c'))
        probe=C.CDLL(str(Path(tmp)/'cold.so')).txm_boot_range_read
        probe.argtypes=[C.POINTER(cold.Cold),U,C.c_void_p,C.c_size_t,C.POINTER(Range)]
        for actor in ('target','C'):
            slots=load_topology(actor)
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=late_phase(actor,case,reader)
                tree=tree_input(ram)
                data=ram.read(base+0xa5418+40*item['index'],40)
                assert data==bytes.fromhex(item['raw'])
                descriptor=struct.unpack_from('<Q8xI',data,16)
                frame,events=shared.original(base,ram) if actor=='target' else shared.reference(base,ram,tmp)
                publishers[actor]=(frame,events)
                assert len(events)==34 and struct.unpack_from('<I',frame,0x158)[0]==len(slots)==10
                row,words=cold.run(fn,case,ram,raw,parsed,entries=2049,list_count=1,
                                   shared=frame[0xd0:0x160],records=Records(tmp,(0,)),used_pages=used,
                                   tree_bytes=tree,consumer=continuation(probe,descriptor))
                r=row['records']
                assert len(r['items'])==r['service_gaps']==1 and r['field_stores']==4
                assert r['allocated']==log.N+cold.PAGE+32768
                outputs[actor]=row
                seen.update(words)
                print(actor,row['consumer'],flush=True)
    assert publishers['target']==publishers['C'] and outputs['target']==outputs['C']
    out=handoff.LIVE/'txm-boot-range'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_TXM_BOOT_RANGE',actors=outputs,
          source=str(STACKS/'debug-publish'),shared_events=publishers['target'][1],
          scope='Single input item, separate record service boundary. Continuous array return to next call. '
                'Compare startup metadata only, no parsing of the referenced image.',
          words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)}))
    print('PASS_TXM_BOOT_RANGE',len(seen))


if __name__=='__main__':
    main()
