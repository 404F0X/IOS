"""Explicit884c8 component ABI on real same-domain AVAILABLE metadata.

This experiment preserves flags17b and the actual boot chain's TXM-rx stop.
Its output is a component result, never a post75cc8 boot checkpoint.
"""
from research.apfs_pageout import page_ownership

B=page_ownership.B
SCOPE='component-ABI-experiment'
CALLER='explicit884c8ABI'
UNMET_BOOT=['TXM-rx loader property','76300 bit14 publication']
ENTRY=B+0x884c8
RETURN=B+0x760f0


class AvailableRetypeArch(page_ownership.PageOwnershipArch):
    def standard_tlbi(self,pc,word):
        # A TLBI with no currently valid matching translation is still a
        # real operation. The inherited provider's nonempty-selection check
        # was a restriction of its earlier one-leaf experiment.
        if pc!=B+0x86ee0:return super().standard_tlbi(pc,word)
        self._bound(pc)
        if word!=0xd50883e9 or self.code_words.get(pc-B)!=(word,'tlbi vaale1is, x9'):
            self._stop(pc,'NEED_TARGET_COMPONENT_VAALE1IS')
        memory,finite=self.memory,self.finite
        if finite.memory is not memory or finite.state is not self.state or self.pipeline_arch.nxs.tlbi is not finite:
            self._stop(pc,'NEED_SAME_COMPONENT_FINITE_DOMAIN')
        with memory.domain.serial_section():
            ids=finite._validate();value=self.state['x'][9]
            if type(value)is not int or not 0<=value<(1<<64) or (value>>44)&15:
                self._stop(pc,'UNSUPPORTED_COMPONENT_TLBI_OPERAND')
            field=(value&((1<<44)-1))&~3;va=field<<12
            if va&(1<<47):va|=((1<<64)-1)^((1<<48)-1)
            matching=[e for e in finite.entries if finite._match(e,va,e['asid'])]
            selected=[e for e in matching if e['valid']]
            old=[a for a in finite.accesses if finite._match(ids[a['entry']],va,ids[a['entry']]['asid'])]
            xs0=[a for a in old if a['xs']==0]
            request=dict(id=len(finite.requests)+1,pc=pc,word=word,operation='VAALE1IS',operand=value,
                asid=None,asid_scope='all',ttl=0,va=va,granule=16384,invalidated=[e['id']for e in selected],
                old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=all(a['complete']for a in old),
                xs1_policy='standard-all-XS',following_dsb='separate startup barrier')
            request['status']='completed'if request['old_accesses_complete']else'issued-pending-old-accesses'
            for entry in selected:entry['valid']=False
            finite.requests.append(request)
            memory.domain._record(memory.actor,'tlbi-issued',pc,va,16384,word=word,request_id=request['id'],
                operand=value,invalidated=request['invalidated'],scope='inner-shareable',status=request['status'],
                xs_scope='all',asid_scope='all',operation='VAALE1IS',scope_experiment=SCOPE)
            return request


def prepare(artifact_root,checkpoint):
    p,prior,kb,ka,saved=page_ownership.restore(artifact_root,checkpoint)
    arch=AvailableRetypeArch.__new__(AvailableRetypeArch)
    arch.__dict__.update(prior.__dict__);p.route.a=arch
    # Use only the saved actual descriptor's name pointer. The old/new kind
    # and return address are explicit function-call inputs, not memory stores.
    rows=int.from_bytes(p.backing.data[0xa5410:0xa5414],'little');available=[]
    for i in range(rows):
        row=0xa5418+40*i;name=int.from_bytes(p.backing.data[row:row+8],'little')
        if bytes(p.backing.data[name-B:name-B+10]).split(b'\0')[0]==b'AVAILABLE':available.append(name)
    assert len(available)==1
    p.state['pc']=ENTRY;p.state['x'][0]=available[0];p.state['x'][1]=0;p.state['x'][2]=11;p.state['x'][30]=RETURN
    return p,arch,kb,ka,saved


def component_provenance():
    return dict(scope=SCOPE,caller=CALLER,unmet_boot=UNMET_BOOT,
        boot_flags='0x17b',enclosing75cc8_executed=False,post_gate_boot_checkpoint=False)
