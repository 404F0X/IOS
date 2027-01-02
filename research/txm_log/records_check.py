"""Compare 21G101 TXM startup record fragments with an explicit service gap."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import PAGE, Read, U, I, Y, load, write, log, arm, uc, handoff, LoaderBacking
from monitor_topology import STACKS, load_topology
from monitor_tree_check import tree_input
import monitor_shared_check as shared

P=C.c_void_p
class Call(C.Structure):
    _fields_=[('record',U),('capacity',U),('length',U),('index',I),('count',I)]


class Records:
    def __init__(self,tmp,slots,*,locate=False):
        self.slots=slots
        self.boundary=None
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        self.request=lib.txm_record_request
        self.request.argtypes=[C.POINTER(cold.Cold),P,I,Read,P,C.POINTER(Call)]
        self.locate=lib.txm_record_location if locate else None
        if self.locate:
            self.locate.argtypes=[C.POINTER(cold.Cold),C.POINTER(Call),Read,P,C.POINTER(U)]
        self.store=lib.txm_record_store
        self.store.argtypes=[C.POINTER(cold.Cold),C.POINTER(Call),Read,P,P,P]
        self.table=lib.txm_cold_table
        self.table.argtypes=[C.POINTER(cold.Cold),Read,P,I,P,C.c_size_t]

    def prepare(self,u,boot,backing,room,ram):
        self.base=backing
        # Caller-owned input records are separate from the arena. Reverse
        # their order so that indexing a contiguous span by slot cannot pass.
        self.start=backing+0x100000
        self.vector=struct.unpack_from('<Q',boot,0x40)[0]
        self.count=len(self.slots)
        size=self.count*PAGE
        assert log.N+room<=self.start-backing
        for va,n in ((backing,log.N+room),(self.start,size)):
            pa=ram.pa(va,n)
            assert not any(pa<a+len(b) and a<pa+n for a,b in ram.reader.overlays)
        self.ptrs=[self.start+(self.count-1-i)*PAGE for i in range(self.count)]
        self.physical=[ram.pa(va,PAGE) for va in self.ptrs]
        self.array=struct.pack('<'+'Q'*self.count,*self.ptrs)
        u.mem_write(self.vector,self.array)
        seed=b''.join(bytes([0x51+i])*PAGE for i in range(self.count))
        u.mem_map(self.start,size)
        u.mem_write(self.start,seed)
        self.records=(Y*size).from_buffer_copy(seed)

    def compare(self,u,image,s,boot,data,read,requests,queries):
        pc=lambda:u.reg_read(arm.UC_ARM64_REG_PC)-image
        reg=lambda k:u.reg_read(arm.UC_ARM64_REG_X0+k)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        accesses=[]
        stores=[]
        def trace(m,kind,a,n,v,_):
            if kind==uc.UC_MEM_READ:
                accesses.append((pc(),a,n))
            elif pc() in (0x20874,0x20878,0x2087c):
                stores.append((pc(),a,n,v&((1<<(8*n))-1)))
        u.hook_add(uc.UC_HOOK_MEM_READ,trace,begin=self.vector,end=self.vector+len(self.array)-1)
        u.hook_add(uc.UC_HOOK_MEM_WRITE,trace,begin=self.start,end=self.start+len(self.records)-1)
        @Read
        def vector(_,a,n,out):
            off=a-self.vector
            if n!=8 or not 0<=off<=len(self.array)-n: return 0
            out[0]=int.from_bytes(self.array[off:off+n],'little')
            return 1
        results=[]
        def segment(begin,end):
            self.boundary=end
            try:
                u.emu_start(image+begin,image+end,count=150000)
            except uc.UcError as error:
                raise RuntimeError((hex(begin),hex(pc()),hex(end),reg(23),hex(reg(26)))) from error
            finally:
                self.boundary=None
        def match_stage(q,p):
            assert queries[q:]==list(s.queries[:s.query_count])
            assert requests[p:]==list(s.pages[:s.page_count])
            for k,(off,kind) in log.FIELDS.items():
                assert int.from_bytes(u.mem_read(image+off,C.sizeof(kind)),'little')==getattr(s.log,k),k
            assert bytes(u.mem_read(self.base,len(data)))==bytes(data)
        for i in range(self.count):
            call=Call()
            rc=self.request(C.byref(s),boot,i,vector,None,C.byref(call))
            segment(0x20808 if i==0 else 0x20820,0x2084c)
            assert not rc and pc()==s.stop==0x2084c,(rc,hex(pc()),s.stop)
            assert accesses[-1]==(0x20820,self.vector+8*i,8)
            assert reg(0)==sp+0x18 and reg(1)==0x23
            assert (reg(23),reg(26))==(i,call.record)
            assert bytes(u.mem_read(sp+0x18,24))==bytes(call)[:24]
            assert bytes(u.mem_read(self.start,len(self.records)))==bytes(self.records)

            location={}
            if self.locate:
                physical=U()
                rc=self.locate(C.byref(s),C.byref(call),read,None,C.byref(physical))
                segment(0x2084c,0x22890)
                assert rc==0 and pc()==s.stop==0x22890,(rc,hex(pc()),hex(s.stop))
                assert reg(0)==physical.value==self.physical[i]
                assert (reg(1),reg(2),reg(23),reg(26))==(PAGE,0x23,i,call.record)
                assert u.reg_read(arm.UC_ARM64_REG_LR)==image+0x20850
                assert u.reg_read(arm.UC_ARM64_REG_SP)==sp
                assert bytes(u.mem_read(self.start,len(self.records)))==bytes(self.records)
                location=dict(physical=hex(physical.value),service_stop=hex(pc()))

            # The separate 20850 ABI consumes preserved registers and
            # caller storage. It assumes no result from the pending service.
            q,p=len(queries),len(requests)
            at=log.N+i*PAGE
            rc=self.store(C.byref(s),C.byref(call),read,None,
                          C.byref(self.records,call.record-self.start),C.byref(data,at))
            end=0x2088c if i+1==self.count else 0x20820
            segment(0x20850,end)
            assert not rc and pc()==s.stop==end,(rc,hex(pc()),s.stop)
            assert reg(23)==i+1
            match_stage(q,p)
            assert s.results[0]==self.base+at
            assert bytes(u.mem_read(self.start,len(self.records)))==bytes(self.records)
            assert stores[-4:]==[(0x20874,call.record+0x3c70,8,PAGE),
                                 (0x20878,call.record+0x3c60,8,s.results[0]),
                                 (0x20878,call.record+0x3c68,8,PAGE),
                                 (0x2087c,call.record+0x3c7a,1,i)]
            results.append(dict(index=i,input=hex(call.record),workspace=hex(s.results[0]),
                                cursor=hex(s.log.cursor),request_stop='0x2084c',store_stop=hex(end),**location))
        assert len(accesses)==self.count and len(stores)==4*self.count
        q,p=len(queries),len(requests)
        s.query_count=s.page_count=0
        entries=struct.unpack_from('<I',boot,12)[0]
        offset=log.N+self.count*PAGE
        rc=self.table(C.byref(s),read,None,entries,C.byref(data,offset),len(data)-offset)
        segment(0x2088c,0x20894)
        assert not rc and pc()==s.stop==0x20894
        match_stage(q,p)
        assert int.from_bytes(u.mem_read(image+0x10438,8),'little')==s.table==self.base+offset
        assert int.from_bytes(u.mem_read(image+0x10430,4),'little')==s.entries==entries
        assert s.log.allocated==offset+s.table_bytes
        assert bytes(u.mem_read(self.vector,len(self.array)))==self.array
        return dict(slots=list(self.slots),items=results,table=hex(s.table),entries=s.entries,
                    allocated=s.log.allocated,cursor=hex(s.log.cursor),record_bytes=len(self.records),
                    field_stores=len(stores),stop=hex(pc()),external_page_requests=list(map(hex,requests)),
                    service_gaps=self.count)


def late_phase(actor,case,reader):
    # Locate the old region rows by the producer's observed accesses. Read
    # all bytes, including the DEBG link, from the later actor's own RAM.
    loc=load(handoff.ROOT/('phase/target.json.gz' if actor=='target' else 'C-v1/C.json.gz'))
    if actor=='C': loc=loc['stages'][-1]
    saved=load(STACKS/'debug-publish'/('target.json.gz' if actor=='target' else 'C-v1/C.json.gz'))
    ram=handoff.Phase(case,dict(overlays=saved['overlays'],
                               translated_accesses=loc['translated_accesses']),reader,root_children=4)
    (store,)=[a for a in saved['accesses'] if a[0]=='w' and a[1]==case['barrier_image_base']+0x75e74]
    assert int.from_bytes(ram.read(store[2],8),'little')==ram.header
    return ram


def main():
    case=load(handoff.ROOT/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    base=case['barrier_image_base']
    used=load(STACKS/'C-v1/checks.json')['pool_used_after']
    outputs={}
    seen=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('records.c',))
        for actor in ('target','C'):
            slots=load_topology(actor)
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=late_phase(actor,case,reader)
                tree=tree_input(ram)
                frame,events=shared.original(base,ram) if actor=='target' else shared.reference(base,ram,tmp)
                assert len(events)==34 and struct.unpack_from('<I',frame,0x158)[0]==len(slots)
                controller=Records(tmp,slots)
                row,words=cold.run(fn,case,ram,raw,parsed,entries=2049,list_count=len(slots),
                                   shared=frame[0xd0:0x160],records=controller,used_pages=used,
                                   tree_bytes=tree)
                outputs[actor]=row
                seen.update(words)
                r=row['records']
                print(actor,len(tree),row['retired'],r['instructions'],r['allocated'],r['stop'],flush=True)
    assert outputs['target']==outputs['C']
    out=handoff.LIVE/'txm-records'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_RECORD_FRAGMENTS',source=str(STACKS/'debug-publish'),
                fixture='Use published topology for sample size only. Record addresses, initial '
                        'bytes, list and arena placement are explicit software inputs.',
                scope='Separate original fragments before and after each external record call. '
                      'No record-service implementation or continuous execution claim.',
                pool_pages_already_used=used,actors=outputs,
                words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(seen)})
    write(out/'checks.json',report)
    print(report['status'],len(seen))


if __name__=='__main__':
    main()
