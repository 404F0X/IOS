"""Compare the first caller-owned TXM record with the 21G101 call boundary."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U,I,Y,log,load,write,handoff,LoaderBacking,arm,uc,Read,PAGE
from caller_records_check import caller_phase
from records_check import Call,Records
from monitor_start_check import MonitorRead,Run,Options,install


class Pending(C.Structure):
    _fields_=[('call',Call),('physical',U),('kind',I),('waiting',I)]


def physical_start(fn,backing,o,vector):
    events=[]
    errors=[]
    @MonitorRead
    def physical(_,a,out,n):
        try:
            b=backing.read(a,n)
            if len(b)!=n: return 0
            C.memmove(out,b,n)
            events.append(('snapshot',a,n))
            return 1
        except Exception as e:
            errors.append(type(e).__name__)
            return 0
    @Read
    def caller(_,a,n,out):
        events.append(('caller',a,n))
        if a!=o.list or n!=8 or len(vector)<n: return 0
        out[0]=int.from_bytes(vector[:n],'little')
        return 1
    result,pending=Run(),Pending()
    size=log.N+0xc000+o.records*PAGE
    space=(Y*size).from_buffer_copy(b'\xa5'*size)
    rc=fn(C.byref(o),physical,None,space,C.byref(space,log.N),size-log.N,C.byref(result),
          caller,None,C.byref(pending))
    assert rc==result.memory_status==result.component_status==0 and not errors,(rc,errors)
    assert result.stage==5 and not result.model.stop and result.cold.page_count==2
    assert result.cold.entries==result.cold.table==result.cold.table_bytes==0
    assert bytes(space)[log.N:]==b'\xa5'*(size-log.N)
    assert [e for e in events if e[0]=='caller']==[('caller',o.list,8)]
    i=events.index(('caller',o.list,8))
    if len(vector)<8:
        assert result.cold.stop==0x20808 and pending.waiting==1 and i==len(events)-1
        assert not any((pending.physical,pending.kind,pending.call.record))
    else:
        assert result.cold.stop==0x22890 and not pending.waiting and pending.call.count==o.records
        assert pending.call.record==int.from_bytes(vector[:8],'little')
    return result,pending,bytes(space),events[i+1:]


class First(Records):
    def prepare(self,u,boot,backing,room,ram):
        super().prepare(u,boot,backing,room,ram)
        self.source=ram
        assert self.array[:8]==self.vector_head

    def compare(self,u,image,s,boot,data,read,requests,queries):
        result,pending,space,after=self.observed
        assert boot==bytes(result.input)
        assert bytes(data)==space and bytes(s)==bytes(self.waiting.cold)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        count,rows=struct.unpack_from('<QQ',s.config,8)
        target_reads=[]
        list_reads=[]
        def trace(m,kind,a,n,value,_):
            if count<=a<rows+24*len(self.source.rows):
                target_reads.append(('snapshot',self.source.pa(a,n),n))
            if self.vector<=a<self.vector+len(self.array):
                list_reads.append((a,n))
        u.hook_add(uc.UC_HOOK_MEM_READ,trace)
        self.boundary=0x22890
        u.emu_start(image+0x20808,image+self.boundary,count=2000)
        assert u.reg_read(arm.UC_ARM64_REG_PC)==image+self.boundary
        assert list_reads==[(self.vector,8)] and target_reads==after and after
        reg=lambda i:u.reg_read(arm.UC_ARM64_REG_X0+i)
        assert (reg(0),reg(1),reg(2))==(pending.physical,pending.call.length,pending.kind)
        assert (reg(23),reg(26))==(pending.call.index,pending.call.record)
        assert u.reg_read(arm.UC_ARM64_REG_LR)==image+0x20850
        assert u.reg_read(arm.UC_ARM64_REG_SP)==sp
        assert bytes(u.mem_read(sp+0x18,24))==bytes(pending.call)[:24]
        assert bytes(u.mem_read(self.start,len(self.records)))==bytes(self.records)
        assert bytes(u.mem_read(self.base,len(space)))==space
        # Keep the existing instruction runner's independent typed row trace.
        @Read
        def vector(_,a,n,out):
            if (a,n)!=(self.vector,8): return 0
            out[0]=self.ptrs[0]
            return 1
        call,address=Call(),U()
        assert self.request(C.byref(s),boot,0,vector,None,C.byref(call))==0
        assert self.locate(C.byref(s),C.byref(call),read,None,C.byref(address))==0
        assert bytes(call)==bytes(pending.call) and address.value==self.physical[0]==pending.physical
        assert bytes(s)==bytes(result.cold)
        return dict(count=self.count,record_index=call.index,caller_reads=len(list_reads),
                    snapshot_reads_after_vector=len(after),request_bytes=call.length,
                    request_kind=pending.kind,stop=hex(s.stop),working_bytes=len(space),
                    unmodified_record_bytes=len(self.records),external_service_executed=False)


def main():
    case=load(handoff.ROOT/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    saved=load(handoff.LIVE/'txm-caller-records/checks.json')['actors']['C']['records']['items']
    outputs={}
    with tempfile.TemporaryDirectory() as tmp:
        entry=cold.build(tmp,('boot_input.c','model_bus.c','monitor_start.c',
                              '../vm_bootstrap/monitor_regions.c'))
        fn=C.CDLL(str(Path(tmp)/'cold.so')).txm_monitor_start_list
        fn.argtypes=[C.POINTER(Options),MonitorRead,C.c_void_p,C.c_void_p,C.c_void_p,
                     C.c_size_t,C.POINTER(Run),Read,C.c_void_p,C.POINTER(Pending)]
        reader,o,stores=install('caller','C')
        with closing(reader),closing(LoaderBacking(case['plan'])) as reference:
            ram=caller_phase(case,'target',reference)
            o.list=log.BOOT+0x800
            o.extra=0x6162636465666768
            for n in (1,10):
                o.records=n
                # Only the software caller's original pointer is supplied to C.
                # The guest independently rebuilds the reverse-ordered full list.
                first=First(tmp,range(n),locate=True)
                first.vector_head=struct.pack('<Q',int(saved[-n]['input'],16))
                first.waiting,_,unchanged,_=physical_start(fn,reader,o,b'')
                first.observed=physical_start(fn,reader,o,first.vector_head)
                assert first.observed[2]==unchanged
                def inputs(u,boot):
                    struct.pack_into('<Q',boot,0x58,ram.boot_va+108)
                row,_=cold.run(entry,case,ram,raw,parsed,entries=o.entries,list_count=n,
                               shared=ram.shared,records=first,used_pages=ram.used,
                               input_provider=inputs,page_calls=[])
                outputs[str(n)]=dict(**row['records'],cold_instructions=row['retired'],
                                     missing_list_stop=hex(first.waiting.cold.stop))
                print(n,outputs[str(n)],flush=True)
    out=handoff.LIVE/'txm-physical-record'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_PHYSICAL_TXM_FIRST_RECORD',cases=outputs,
          retired_producer_stores=stores,caller_vector_source='txm-caller-records',
          scope='List separately supplied. Requests only. No service or post-service execution.'))
    print('PASS_PHYSICAL_TXM_FIRST_RECORD')


if __name__=='__main__':
    main()
