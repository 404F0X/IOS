"""Continue the normal TXM boot range over each SPTM image's own region table."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

from boot_range_check import Range, continuation
import cold_check as cold
from cold_check import U, I, Read, PAGE, log, arm, uc, load, write, handoff, LoaderBacking
from records_check import Records
from boot_input_check import provider
from caller_records_check import caller_phase
from monitor_constructor_input import ROOT, ConstructorPhase
from sptm_loader_plan import static_module_input

class Extent(C.Structure):
    _fields_=[('base',U),('capacity',U),('length',U),('accounted',I),('requests',I)]


Request=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,U)


def consume(lib,descriptor,source,ram,calls):
    lookup=lib.txm_boot_range_read
    lookup.argtypes=[C.POINTER(cold.Cold),U,C.c_void_p,C.c_size_t,C.POINTER(Range)]
    prepare=lib.txm_boot_extent_prepare
    prepare.argtypes=[C.POINTER(cold.Cold),C.POINTER(Range),Read,Request,C.c_void_p,C.POINTER(Extent)]
    index_start=lib.txm_boot_index_start
    index_start.argtypes=[C.POINTER(cold.Cold),C.POINTER(Extent),Read,C.c_void_p]

    def run(u,image,s,data,tree,read,queries,requests):
        def after(m,image,s,data,extent):
            sp=m.reg_read(arm.UC_ARM64_REG_SP)
            caller=m.reg_read(arm.UC_ARM64_REG_X8)
            assert caller==sp+0x28
            reg=lambda i:m.reg_read(arm.UC_ARM64_REG_X0+i)
            current=lambda:m.reg_read(arm.UC_ARM64_REG_PC)-image
            account=image+0x5cc30
            number=lambda:int.from_bytes(m.mem_read(account,4),'little')
            observed=[]
            updates=[]
            def counter(m,kind,a,width,v,_):
                if kind==uc.UC_MEM_WRITE:
                    updates.append((current(),width,v&0xffffffff))
            m.hook_add(uc.UC_HOOK_MEM_WRITE,counter,begin=account,end=account+3)
            @Request
            def requested(_,p,a,b,c):
                observed.append((0x222ac,p,a,b,c))
                return 1
            initial=number()
            result=Extent(accounted=initial)
            first=len(calls)
            before=len(queries)
            rc=prepare(C.byref(s),C.byref(extent),read,requested,None,C.byref(result))
            assert rc==0 and result.requests==descriptor[1],rc
            try:
                m.emu_start(image+0x1cf9c,image+0x1cfa0,count=16000)
            except uc.UcError as error:
                raise RuntimeError((hex(current()),len(calls))) from error
            assert current()==0x1cfa0 and m.reg_read(arm.UC_ARM64_REG_SP)==sp,hex(current())
            assert calls[first:]==observed and requests[first:]==[x[1] for x in observed]
            assert queries[before:]==list(s.queries[:s.query_count])==[extent.physical]
            assert updates==[(0x222b4,4,(initial+(k+1)*PAGE)&0xffffffff) for k in range(result.requests)]
            assert number()==result.accounted
            assert bytes(m.mem_read(caller,24))==bytes(result)[:24]
            assert bytes(m.mem_read(s.log.base,len(data)))==bytes(data)
            assert result.base==descriptor[2] and ram.pa(result.base,result.capacity)==extent.physical
            assert result.length==result.capacity==source['allocation']
            assert source['base']==extent.physical and source['length']<=result.length
            # The reader admits only the file-backed subspan, even though
            # Unicorn maps complete pages. This run consumes the header only.
            known=ram.read(result.base,source['length'])
            restored=log.REPO.parent/'recovered-artifacts/firmware/090-92050-098.dmg.trustcache.payload'
            assert known==restored.read_bytes()
            version,entries=struct.unpack_from('<I16xI',known)
            assert version==2 and 24+24*entries==len(known)
            file_reads=[]
            model_reads=[]
            @Read
            def file_word(_,addr,n,out):
                pos=addr-result.base
                if not 0<=pos<=len(known)-n: return 0
                model_reads.append((pos,n))
                out[0]=int.from_bytes(known[pos:pos+n],'little')
                return 1
            def file_read(m,op,a,n,v,_):
                pos=a-result.base
                assert 0<=pos<=len(known)-n
                assert bytes(m.mem_read(a,n))==known[pos:pos+n]
                file_reads.append((pos,n))
            m.mem_map(result.base,result.capacity)
            m.mem_write(result.base,known)
            m.hook_add(uc.UC_HOOK_MEM_READ,file_read,begin=result.base,end=result.base+result.capacity-1)
            rc=index_start(C.byref(s),C.byref(result),file_word,None)
            assert rc==0 and s.stop==0x20bdc
            m.emu_start(image+0x1cfa0,image+0x1d028,count=100)
            assert current()==s.stop and file_reads==model_reads==[(0,4),(4,4)],(hex(current()),file_reads)
            assert (reg(24),reg(25))==(result.base,result.base+result.capacity)
            assert (reg(0),reg(1))==(s.diagnostic,s.detail)==(0x25,0)
            return dict(stop=hex(current()),external_requests=len(observed),descriptor_bytes=24,
                        actor_descriptor_matches=True,account_before=initial,account_after=number(),
                        counter_writes=updates,mapped_bytes=result.capacity,file_bytes=len(known),
                        unknown_tail=result.capacity-len(known),file_reads=file_reads,
                        file_version=version,module_entry_count=entries,diagnostic=hex(s.diagnostic),
                        descriptor=[hex(result.base),result.capacity,result.length],
                        input_kind='IPSW module; iBoot directory not present',runtime_input_available=False)
        return continuation(lookup,descriptor[:2],after)(u,image,s,data,tree)
    return run


def main(phase):
    complete=phase=='constructor'
    root=ROOT if complete else handoff.ROOT
    case=load(root/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    source,=[r for r in case['plan']['rows'] if r['name']=='TrustCache']
    module=static_module_input(source['descriptor']['source'])
    assert module['extents']==source['descriptor']['extents']
    assert module['input_kind']=='standalone v2 module'
    outputs={}
    seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('boot_range.c','boot_extent.c','boot_input.c','records.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=(ConstructorPhase if complete else caller_phase)(case,actor,reader)
                pa,va,pages=ram.images['TrustCache']
                assert ram.pa(va,pages*PAGE)==pa
                calls=[]
                # List length is an explicit sample parameter, independent
                # of the count in the imported SPTM configuration.
                count=10 if complete else 0
                records=Records(tmp,tuple(range(count)),locate=True) if count else None
                row,words=cold.run(fn,case,ram,raw,parsed,entries=2049,records=records,list_count=count,
                                   shared=ram.shared,used_pages=ram.used,tree_bytes=ram.serialized,
                                   input_provider=provider(lib,ram),
                                   consumer=consume(lib,(pa,pages,va),source,ram,calls),page_calls=calls)
                assert row['consumer']['records']==count
                assert len(calls)==4+pages+count
                kinds=[0x32]*2+[0x25]*count+[0x24]*2
                assert calls[:-pages]==[(0x222ac,int(row['arena'],16)+i*PAGE,0,t,0)
                                         for i,t in enumerate(kinds)]
                row['service_requests']=calls
                row['source_inventory']=dict(images=len(ram.images),regions=len(ram.rows),pool_used=ram.used)
                outputs[actor]=row
                seen.update(words)
                result=row['consumer']['following']
                assert module['module_entries']==result['module_entry_count']
                print(actor,result['stop'],len(calls),result['file_bytes'],result['unknown_tail'],
                      result['diagnostic'],row['consumer']['instructions'],flush=True)
    assert outputs['target']==outputs['C']
    out=handoff.LIVE/('txm-constructor-extent' if complete else 'txm-caller-extent')
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_TXM_BOOT_EXTENT_DIAGNOSTIC',actors=outputs,
          source=str(ROOT if complete else handoff.LIVE/'monitor-caller'),
          scope='Original page request wrappers, external service observations only. '
                'Record service gaps when nonempty. The loader file reaches its actual diagnostic.',
          file_role=module['role'],reference='xnu-10063.141.1 bsd/sys/trust_caches.h:58-65',
          module_reference='blacktop/ipsw 3131ba714bbfa1c6b3b75998b637d265621fbae7 internal/commands/fw/trustcache.go',
          words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)}))
    print('PASS_TXM_BOOT_EXTENT_DIAGNOSTIC',phase,len(seen))


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--phase',choices=('caller','constructor'),default='caller')
    main(p.parse_args().phase)
