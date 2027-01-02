"""Explicit PA-backed component view after the real region-pointer publishers.

This is an address-storage ABI, not a TTBR/MMU transition.  Region rows are
target-produced.  Uncovered LAB stack storage is a separate allocation.
"""
from .cpu_caller import CPUCallerArch,B

M=(1<<64)-1
PUBLISH_ENTRY=B+0x893cc
PUBLISH_END=B+0x8948c
BASE_PRODUCER=B+0x890c4


class ViewBoundary(RuntimeError):
    def __init__(self,pc,why):self.pc,self.why=pc,why;super().__init__(why)


class PABackedMappedView:
    def __init__(self,physical,abi,storages):
        if (not isinstance(abi,dict) or not abi.get('complete') or
            abi.get('semantics')!='component-regional-PA-storage' or
            abi.get('ttbr_transition_executed') is not False):
            raise ValueError('explicit component mapped-view ABI required')
        self.abi=abi;self.data=bytearray(physical);self.physical_base=abi['physical_base']
        self.regions=[dict(r)for r in abi['regions']];self.storages=storages;self.effects=[]
        assert len(self.data)==abi['physical_size']
        intervals=sorted((r['virtual'],r['virtual']+(r['pages']<<14))for r in self.regions)
        for i,(lo,hi)in enumerate(intervals):
            assert lo<hi and (not i or intervals[i-1][1]<=lo)
        for region in self.regions:
            assert self.physical_base<=region['physical']<=self.physical_base+len(self.data)-(region['pages']<<14)
        for storage in storages:
            assert storage['provenance']=='LAB-caller-stack'
            assert all(storage['virtual']+len(storage['data'])<=lo or storage['virtual']>=hi for lo,hi in intervals)

    def resolve(self,pc,address,width):
        if type(width)is not int or width<=0:raise ValueError('positive memory width required')
        for region in self.regions:
            off=address-region['virtual']
            if 0<=off<=(region['pages']<<14)-width:
                physical=region['physical']+off
                return self.data,physical-self.physical_base,'physical',physical
        for storage in self.storages:
            off=address-storage['virtual']
            if 0<=off<=len(storage['data'])-width:
                return storage['data'],off,storage['name'],None
        raise ViewBoundary(pc,'NEED_EXPLICIT_MAPPED_VIEW_STORAGE_'+hex(address))

    def read(self,pc,address,width):
        data,off,space,physical=self.resolve(pc,address,width)
        return bytes(data[off:off+width])

    def write(self,pc,address,value):
        value=bytes(value);data,off,space,physical=self.resolve(pc,address,len(value))
        data[off:off+len(value)]=value
        self.effects.append(dict(pc=pc,address=address,physical=physical,space=space,bytes=value.hex()))

    def integer(self,address,n=8):return int.from_bytes(self.read(0,address,n),'little')


class MappedViewArch(CPUCallerArch):
    def __init__(self,*args,cold_inventory=None,**kwargs):
        super().__init__(*args,**kwargs);self.cold_inventory=cold_inventory

    def standard_tlbi(self,pc,word):
        # The reused maintenance backend deliberately requires nonempty
        # invalidation witnesses.  This private component ABI additionally
        # represents a declared cold, complete stateless translation cache.
        # No valid entry is fabricated to satisfy the old witness gate.
        if self.cold_inventory is None:return super().standard_tlbi(pc,word)
        self._bound(pc);finite,memory=self.finite,self.memory
        if (self.cold_inventory!=dict(complete=True,provenance='LAB',
                semantics='stateless-regional-projection-no-TLB-fills',initial_valid_entries=[],
                outstanding_accesses=[]) or
            pc not in (B+0x86ee0,B+0x86ed4) or
            self.code_words.get(pc-B)!=(word,'tlbi vaale1is, x9'if pc==B+0x86ee0 else'tlbi vale1is, x9') or
            finite.memory is not memory or finite.state is not self.state or
            self.pipeline_arch.nxs.tlbi is not finite):
            self._stop(pc,'NEED_EXPLICIT_COLD_MAPPED_VIEW_TLBI_ABI')
        with memory.domain.serial_section():
            ids=finite._validate();value=self.state['x'][9];ttl=(value>>44)&15
            asid=value>>48
            if ttl or asid>=(1<<finite.context['asid_bits']):self._stop(pc,'UNSUPPORTED_MAPPED_VIEW_TLBI_OPERAND')
            field=(value&((1<<44)-1))&~3;va=(field<<12)&M
            if va&(1<<47):va|=M^((1<<48)-1)
            if ((va>>12)&((1<<44)-1))!=field:self._stop(pc,'UNSUPPORTED_MAPPED_VIEW_TLBI_IA')
            match=lambda e:finite._match(e,va,e['asid']if pc==B+0x86ee0 else asid)
            if any(e['valid']for e in finite.entries)or any(not a['complete']for a in finite.accesses):
                self._stop(pc,'NEED_COLD_COMPLETE_MAPPED_VIEW_INVENTORY')
            old=[a for a in finite.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            request=dict(id=len(finite.requests)+1,pc=pc,word=word,operand=value,
                operation='VAALE1IS'if pc==B+0x86ee0 else'VALE1IS',
                asid=None if pc==B+0x86ee0 else asid,asid_scope='all'if pc==B+0x86ee0 else'selected',
                ttl=ttl,va=va,granule=16384,invalidated=[],
                old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=True,
                xs1_policy='standard-all-XS',following_dsb='separate startup barrier',status='completed',
                component_abi='explicit cold stateless PA-backed view')
            finite.requests.append(request)
            memory.domain._record(memory.actor,'tlbi-issued',pc,va,16384,word=word,
                request_id=request['id'],operand=value,invalidated=[],scope='inner-shareable',
                status='completed',xs_scope='all',asid_scope=request['asid_scope'],operation=request['operation'],
                explicit_cold_inventory=True)
            return request
