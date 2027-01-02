"""New complete96B command-slot lifecycle; retained native inputs stay strict."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess

from community_provider import Image, B
from community_packet import Bus as PacketBus, execute, IA
from community_irq_copy import sign
from accessor import blend

COMM, OWNER, PROVIDER = 0x580000, 0x520000, 0x590000
STACK, STACK_END, RETURN = 0x780000, 0x788000, 0x7FFFA000
VIEW, INNER_VIEW = B+0x7B5CB10, B+0x7B5D950
PACKET, OFFSET = COMM+0x5D0, 0x1092CF4
CTOR_MAPPED_ARGUMENT = B+0x891916C
RANGES = ((0x85ECCDC,0x85ECCF8),(0x899F3AC,0x899F3C4),
    (0x89D90C4,0x89D911C),(0x89D92A4,0x89D92AC),
    (0x895E844,0x895E8A8),(0x895F164,0x895F1AC),
    (0x895EDF4,0x895EF90),(0x895E7D4,0x895E844),
    (0x896CBCC,0x896CBD4),(0x89DAAC0,0x89DAAD4),
    (0x895FBB4,0x895FC10),(0x89DA288,0x89DA364),
    (0x89602A8,0x8960358),(0x8919120,0x8919184),
    (0x8919414,0x8919440),(0x7FC0A50,0x7FC0B2C))


def save(path,obj):
    path.write_text(json.dumps(obj,indent=2)+'\n')


def body(memory,a,n):
    return bytes(memory[a+j] for j in range(n))


class Bus(PacketBus):
    def write(self,pc,address,width,value):
        if any(lo<=address and address+width<=hi for lo,hi in
                [(COMM,COMM+0x8E0),(PROVIDER,PROVIDER+0x60),(STACK,STACK_END)]):
            raw=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:v for j,v in enumerate(raw)})
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,
                value=int.from_bytes(raw,'little')))
        else:
            super().write(pc,address,width,value)


def code_for(kernel):
    im=Image(kernel);code={};rows=[]
    for lo,hi in RANGES:
        for r in im.window(lo,hi):
            code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    # Writable component extents are mapped, but have no readable bytes until
    # the allocator ABI or actual target stores establish them.
    for page in [COMM,PROVIDER,RETURN,*range(STACK,STACK_END,0x1000)]:
        code.setdefault(page,b'')
    return im,code,rows


def restore(kernel,checkpoint):
    """Restore this exact lifecycle and pending provider-method Frame."""
    saved=json.loads(Path(checkpoint).read_text())
    assert saved['provenance']=='NEW_ZERO_ALLOCATION_COMMAND_SLOT_LIFECYCLE'
    bus=Bus();bus.memory={r['address']:r['value']for r in saved['memory']}
    _,code,_=code_for(kernel)
    return dict(bus=bus,frame=copy.deepcopy(saved['frame']),code=code,
        retained_native_frames=copy.deepcopy(saved['retained_native_frames']),
        allocation_abi=copy.deepcopy(saved['allocation_abi']))


def run(kernel,results_root,output,session_tag):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    assert 0<=session_tag<=0xffff
    if (out/'checks.json').exists():
        old=json.loads((out/'checks.json').read_text())
        assert old['session_tag']==session_tag
        print(json.dumps(dict(old,cached=True),indent=2));return old
    save(out/'experiment.json',dict(
        hypothesis='target CAvdApCommCatnip Z_ZERO allocation-return establishes all96 slot bytes; actual ABORT producer and80B enqueue overwrite the prefix while16B tail retains its allocation history',
        expected='new8e0 communication object; complete96B slot; real24-word helper reaches actual provider method and stops at missing mapped-base',
        reject='zero-fill old500000/600000, migrate another Bus provider, fill mapped VA, fabricate native DECODE request',
        input=dict(session_tag=session_tag,origin='explicit new offline ABORT function argument',
            communication=COMM,provider=PROVIDER,owner=OWNER),old_cases_reexecuted=0))
    source=q/'avd-community-queue/slot-0-source/checkpoint.json'
    old=json.loads(source.read_text());original=copy.deepcopy(old['frame'])
    assert original['pc']==B+0x89602D8
    bus=Bus();bus.memory={r['address']:r['value']for r in old['memory']}
    inherited=dict(bus.memory);im,code,rows=code_for(kernel)
    save(out/'retained-original-frame.json',original)
    allocation_abi=dict(kind='EXPLICIT_FRESH_FULL_ZERO_ALLOCATION_RETURN',
        communication=COMM,size=0x8e0,flags='target85ecce8/cc selects4 or8004; both Z_ZERO',
        wrapper_call=B+0x899F3B4,view=VIEW,view_size_field=VIEW+0x2c,
        native_allocator_complete=False,hardware_allocation_observed=False,
        independent_constructor_abi=dict(entry=B+0x89D90C4,x0=COMM,x1=OWNER,x2=PROVIDER),
        packet_is_not_preinitialized='no packet field input; fresh object zero allocation precedes constructors')
    assert int.from_bytes(im.read(VIEW+0x2c,4),'little')==0x8e0
    vf=im.fixup(VIEW+0x10)
    assert im.read(vf['target'],48).split(b'\0')[0]==b'site.CAvdApCommCatnip'
    stages=[];retained_native_frames=dict(original_helper=original)
    all_accesses=[]

    def fresh(pc,assignments=None,sp=STACK_END-0x100):
        f=copy.deepcopy(original);f.update(pc=B+pc,sp=sp,nzcv=0)
        f['x'][30]=RETURN
        f.update(q=[0]*32,fpcr=0,fpsr=0)
        for k,v in (assignments or {}).items():f['x'][k]=v
        return f

    def stage(name,frame,*,boundaries=()):
        path=out/(name+'.json');r=None
        if path.exists():
            cached=json.loads(path.read_text());written=set();same=cached['incoming_frame']==frame
            for e in cached['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='read':
                    raw=e['value'].to_bytes(e['width'],'little')
                    same &= all(a in written or bus.memory.get(a)==v for a,v in
                        zip(range(e['address'],e['address']+e['width']),raw))
            stop=cached['stop']
            same &= stop['kind']!='memory' or stop['first_missing']not in bus.memory
            same &= all(code.get(t['pc'],b'').hex()==t['bytes']for t in cached['trace'])
            if same and stop['kind']!='unicorn_error':
                for e in cached['accesses']:
                    if e['op']=='write':
                        raw=e['value'].to_bytes(e['width'],'little')
                        bus.memory.update({e['address']+j:v for j,v in enumerate(raw)})
                r=cached
        if r is None:
            bus.accesses=[];r=execute(code,frame,bus,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(frame),accesses=copy.deepcopy(bus.accesses),
                memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())])
            save(path,r) # Preserve target first, before C checks/follow-ups.
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']))
        all_accesses.extend(r['accesses']);return r

    def missing(r,pc,address):
        assert r['stop']['kind']=='memory' and r['frame']['pc']==B+pc,r['stop']
        assert r['stop']['address']==address,r['stop']

    native=stage('01-native-new-communication-allocation',fresh(0x85ECCDC,{0:VIEW}))
    missing(native,0x85ECCE0,VIEW+0x28)
    retained_native_frames['communication_allocator']=copy.deepcopy(native['frame'])
    assert not any(COMM<=a<COMM+0x8e0 for a in bus.memory)
    bus.memory.update({COMM+j:0 for j in range(0x8e0)})
    ctor=stage('02-new-full-constructor-to-inner-allocation',
        fresh(0x89D90C4,{0:COMM,1:OWNER,2:PROVIDER},sp=STACK_END-0x200))
    missing(ctor,0x85ECCE0,INNER_VIEW+0x28)
    retained_native_frames['communication_constructor']=copy.deepcopy(ctor['frame'])
    method_fixups=[]
    for slot,target,div in [(0xb0,0x89da288,0xef36),(0xc0,0x89daac0,0x1e6e)]:
        fix=im.fixup(B+0x7b59e38+slot)
        assert (fix['target'],fix['diversity'],fix['auth'],fix['key'],fix['addrdiv'])==(B+target,div,1,0,1)
        raw=sign(fix['target'],blend(fix['field'],div),IA).to_bytes(8,'little')
        assert all(fix['field']+j not in bus.memory for j in range(8))
        bus.memory.update({fix['field']+j:v for j,v in enumerate(raw)})
        method_fixups.append({k:v for k,v in fix.items()if k!='page_chain'})
    # This independent actual packet method may run while whole-constructor
    # inner-object allocation remains paused; it does not finish the constructor.
    abort=stage('03-actual-new-abort-to-native-diagnostic',
        fresh(0x895F164,{0:COMM,1:session_tag},sp=STACK_END-0x1000))
    missing(abort,0x895E7F0,B+0xAC86C50)
    retained_native_frames['diagnostic_counter']=copy.deepcopy(abort['frame'])
    # A finite observer-return ABI executes the observer's real unwind. It
    # leaves its missing global counter untouched, then returns through the
    # actual896cbcc no-op tail and the original enqueue caller stack.
    observer=copy.deepcopy(abort['frame']);observer['pc']=B+0x895E828
    returned=stage('04-explicit-diagnostic-return-and-real-enqueue',observer)
    assert returned['stop']['kind']=='memory' or returned['stop']['kind']=='unbound_code',returned['stop']
    retained_native_frames['abort_after_enqueue']=copy.deepcopy(returned['frame'])
    save(out/'diagnostic-return-abi.json',dict(native_frame=abort['frame'],
        resume=observer,role='independent finite diagnostic observer return ABI',
        native_counter_not_produced=True,unwind='895e828..840 then actual896cbcc RET',
        whole_constructor_complete=False))
    assert body(bus.memory,PACKET,96)==((session_tag<<16)|2).to_bytes(4,'little')+bytes(92)
    assert int.from_bytes(body(bus.memory,COMM+0x114,4),'little')==1
    sender=stage('05-new-real-getter-sender-helper',
        fresh(0x895FBB4,{19:COMM},sp=STACK_END-0x2000))
    missing(sender,0x89602DC,PROVIDER)
    retained_native_frames['helper_before_provider']=copy.deepcopy(sender['frame'])
    # Provider has independent writable storage, with no mapped-base argument.
    # Its actual constructor produces all vptr/version/mode bytes consumed below.
    provider_input=fresh(0x8919120,{0:PROVIDER,1:0xC0DE0001,2:0xC0DE0002,3:0xC0DE0003,4:0},sp=STACK_END-0x3000)
    provider_ctor=stage('06-new-provider-constructor-mapped-argument-stop',provider_input,
        boundaries=(CTOR_MAPPED_ARGUMENT,))
    assert provider_ctor['stop']==dict(kind='component_boundary',pc=CTOR_MAPPED_ARGUMENT)
    retained_native_frames['provider_constructor']=copy.deepcopy(provider_ctor['frame'])
    f=im.fixup(B+0x7B55278)
    assert f['target']==B+0x8919414 and f['diversity']==0x5a12
    encoded=sign(f['target'],blend(f['field'],f['diversity']),IA).to_bytes(8,'little')
    assert all(f['field']+j not in bus.memory for j in range(8))
    bus.memory.update({f['field']+j:v for j,v in enumerate(encoded)})
    helper=stage('07-real-helper-enters-new-provider-method',sender['frame'])
    missing(helper,0x891941C,PROVIDER+0x10)
    packet_reads=[e for e in all_accesses if e['op']=='read' and
        e['address']<PACKET+96 and e['address']+e['width']>PACKET]
    assert packet_reads==[dict(op='read',pc=B+0x89DA2AC,address=PACKET,width=1,value=2),
        dict(op='read',pc=B+0x89602D8,address=PACKET,width=4,value=(session_tag<<16)|2)],packet_reads
    # Final target is saved before independent model compilation/checks.
    final=dict(provenance='NEW_ZERO_ALLOCATION_COMMAND_SLOT_LIFECYCLE',
        frame=helper['frame'],stop=helper['stop'],allocation_abi=allocation_abi,
        retained_native_frames=retained_native_frames,
        memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
        source_checkpoint=str(source),session_tag=session_tag,stages=stages,
        profile=dict(IA=list(IA),IB='community_irq_copy.IB',DA='community_irq_copy.DA'),
        provider_arguments='x1/x2/x3 explicit unused canaries; stop before native x1 mapped-base consumption')
    save(out/'checkpoint.json',final)
    assert all(bus.memory[a]==v for a,v in inherited.items()),'old Bus bytes changed'
    assert not any(0x600000<=a<0x600060 for a in bus.memory)
    assert all(PROVIDER+0x10+j not in bus.memory for j in range(8))
    derived_vptr=int.from_bytes(body(bus.memory,COMM,8),'little')
    assert derived_vptr==sign(B+0x7B59E38,blend(COMM,0x2c2f),__import__('community_irq_copy').DA)
    assert len([e for e in all_accesses if e['op']=='write' and e['address']==COMM and e['pc']==B+0x89D90FC])==1
    prefix_writes={e['address']+j for e in all_accesses if e['op']=='write' and B+0x7FC0A50<=e['pc']<B+0x7FC0B2C for j in range(e['width'])}
    assert set(range(PACKET,PACKET+80))<=prefix_writes
    assert not any(e['op']=='write' and e['address']<PACKET+96 and e['address']+e['width']>PACKET+80 for e in all_accesses)
    shared=out/'command_packet.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),'-o',str(shared)],check=True)
    lib=C.CDLL(str(shared.resolve()));u64=C.c_uint64
    model=lib.command_packet_model;model.argtypes=[C.c_void_p,C.c_void_p]+[u64]*3+[C.c_uint32];model.restype=None
    obj_c=C.create_string_buffer(0x8e0);packet_c=C.create_string_buffer(96)
    model(obj_c,packet_c,OWNER,PROVIDER,derived_vptr,session_tag)
    assert obj_c.raw==body(bus.memory,COMM,0x8e0)
    assert packet_c.raw==body(bus.memory,PACKET,96)
    access_model=lib.packet_access_model;access_model.argtypes=[u64]*3+[C.c_uint32,u64,C.POINTER(u64),C.c_uint32]
    access_model.restype=C.c_int;args=(u64*3)(*helper['frame']['x'][:3])
    assert access_model(PACKET,OFFSET,helper['frame']['x'][20],helper['frame']['x'][19],PROVIDER,args,(session_tag<<16)|2)==1
    restored=restore(kernel,out/'checkpoint.json')
    assert restored['frame']==helper['frame'] and restored['bus'].memory==bus.memory
    assert restored['retained_native_frames']==retained_native_frames
    checks=dict(status='PASS',session_tag=session_tag,
        new_retired_instructions=sum(s['instructions']for s in stages),old_cases_reexecuted=0,
        communication=COMM,allocation_size=0x8e0,packet=PACKET,
        complete_slot_bytes=96,actual_prefix_writer_bytes=80,retained_zero_allocation_tail_bytes=16,
        independent_C='complete8e0 object and all96 slot bytes; actual provider args/source postindex/remaining count',
        native_DECODE_input_supplied=False,original_helper_frame_preserved=True,
        old_receiver_and_old_packet_untouched=True,whole_communication_constructor_complete=False,
        provider_vptr_written_by=B+0x891915C,provider_mapped_base_known=False,
        exact_packet_reads=packet_reads,restore_frame_RAM_native_frames_equal=True,
        helper_word_count=24,helper_source_words_read=1,hardware_writes=0,
        stop=helper['stop'],stages=stages)
    save(out/'target-bindings.json',dict(new_words=rows,allocation_abi=allocation_abi,
        communication_method_fixups=method_fixups,
        write_method_fixup={k:v for k,v in f.items()if k!='page_chain'},
        actual_native_arguments=im.window(0x897572c,0x8975748),
        native_DECODE='receiver=[x20+8],descriptor=[x19+10],w2/w3=[x19+18/1c],tag=[x19+8],flag=byte[x19+28]; descriptor+4/+10 absent',
        synthetic_inputs='explicit new ABORT tag and fresh zero allocation-return; no device request recovery claim'))
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','results-root','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--session-tag',type=lambda s:int(s,0),required=True)
    run(**vars(p.parse_args()))
