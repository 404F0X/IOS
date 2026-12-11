"""Own-Bus arm_init guard producer, entropy/SHA/DRBG and retained zone expansion.

The native missing-guard Frame is retained.  A separate explicit first-use
entropy FUNCTION COMPONENT supplies 64 caller bytes and finite nonce samples;
actual target code publishes Args, computes random words and writes the guard.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import inspect
import json
from pathlib import Path
import subprocess
import sys
import communication_zone_phase as parent
import communication_zone_execute as machine
import decode_request_execute as raw_machine
from community_irq_copy import Missing,sign
from community_packet import IA
from accessor import blend

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'apfs_pageout'))
from zone_random_seed_support import lab_entropy_args,crypto_fixup_fields

B=parent.B
GUARD,INIT,DRBG,SEED=(B+n for n in (0xab4d000,0xabea7e0,0xab2f590,0xabea7e1))
ARGS,SLOT=B+0x79d8e68,B+0x7ad54b0
STACK,END,SOURCE=0x8080000,0x8090000,0x8091000
COPY,COPY_END=B+0x814f6f8,B+0x814f718
GUARD_ENTRY,GUARD_END=B+0x814fe24,B+0x814fe38
COUNTER=B+0x8138544
save,load,delta,put=parent.save,parent.load,parent.delta,parent.put
PROVENANCE='AVD_EXPLICIT_FIRST_USE_ENTROPY_FUNCTION_COMPONENT'


def executor():
    """Reuse the strict runner with a finite larger crypto budget and PACIA.

    This adapts host architectural handling; guest words are unchanged.
    The original runner already executes the remaining instructions in Unicorn.
    """
    source=inspect.getsource(raw_machine.execute)
    assert source.count('len(trace)>=3000')==1
    source=source.replace('len(trace)>=3000','len(trace)>=200000')
    source=source.replace("elif op in ('pacda','autda'):","elif op in ('pacda','autda','pacia','autia'):")
    source=source.replace("v=sign(reg(x),reg(y),DA)if op=='pacda'else auth(reg(x),reg(y),DA,pc,op)",
        "key=IA if op.endswith('ia')else DA\n            v=sign(reg(x),reg(y),key)if op.startswith('pac')else auth(reg(x),reg(y),key,pc,op)")
    source=source.replace("if op=='pacda':events.append", "if op.startswith('pac'):events.append")
    scope=dict(raw_machine.__dict__);exec(compile(source,__file__+':strict_crypto_runner','exec'),scope)
    wrapper=dict(machine.__dict__);wrapper['raw_execute']=scope['execute']
    exec(compile(inspect.getsource(machine.execute),__file__+':architectural_runner','exec'),wrapper)
    return wrapper['execute']


class Bus(parent.Bus):
    extents=((GUARD,GUARD+8),(INIT,INIT+33),(DRBG,DRBG+0x140),
        (ARGS,ARGS+0x188),(SLOT,SLOT+8),(STACK,END),(SOURCE,SOURCE+0x188))
    def write(self,pc,a,n,v):
        if any(lo<=a and a+n<=hi for lo,hi in self.extents):
            v&=(1<<(n*8))-1;put(self.memory,a,v,n)
            self.accesses.append(dict(op='write',pc=pc,address=a,width=n,value=v))
        else:super().write(pc,a,n,v)


def binding(kernel,q):
    im,code,rows,sizes,published,maximum=parent.binding(kernel)
    # Code only: no checkpoint, output, architecture object or data is imported.
    receipt=load(Path(q)/'ane-initializer-registry-seed/map/source-receipt.json')
    extra={int(w[0],16):bytes.fromhex(w[1])for f in receipt['functions']for w in f['words']}
    for pc,raw in extra.items():
        assert im.read(pc,4)==raw,(hex(pc),'target word mismatch')
    code.update(extra)
    for lo,hi in ((0x814fe24,0x814fe38),(0x814f6f8,0x814f718)):
        for row in im.window(lo,hi):code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    for a,n in ((GUARD,8),(INIT,33),(DRBG,0x140),(ARGS,0x188),(SLOT,8),(STACK,END-STACK),(SOURCE,0x188)):
        for page in range(a&~4095,(a+n+4095)&~4095,4096):code.setdefault(page,b'')
    for a in (COPY_END,GUARD_END):code.setdefault(a,b'')
    return im,code,rows,sizes,published,maximum


def restore(kernel,checkpoint):
    s=load(checkpoint);assert s['provenance']==PROVENANCE
    old=parent.restore(kernel,s['parent_checkpoint'])
    _,code,_,sizes,published,maximum=binding(kernel,Path(checkpoint).parent.parent)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory
    for d in s['memory_delta']:
        bus.memory.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
    return dict(bus=bus,frame=s['frame'],code=code,registers=s['registers'],
        caller_frame=s['caller_frame'],factory_frame=s['factory_frame'],native_frames=s['native_frames'],
        input_abi=s['input_abi'],stop=s['stop'],stages=s['stages'])


def run(kernel,results_root,output,*,entropy_hex,nonce,first_use_component):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    entropy=bytes.fromhex(entropy_hex)
    assert first_use_component and len(entropy)==64 and 0<=nonce<1<<64
    if (out/'checks.json').exists():
        checks=load(out/'checks.json');assert checks['status']=='PASS'
        previous=load(out/'checkpoint.json.gz')['input_abi']
        assert previous['synthetic_entropy']==entropy.hex()and previous['nonce']==nonce,'new inputs require a new output directory'
        if not checks.get('independent_C_consumer_choice_and_final_DRBG_equal'):
            return check_consumer_saved(kernel,out)
        print(json.dumps(dict(checks,cached=True),indent=2));return checks
    save(out/'experiment.json',dict(
        hypothesis='actual arm_init guard call and PE seed/SHA/HMAC-DRBG can execute on this recipient Bus under explicit first-use function inputs; its real guard writer then enables the already-paused zone expander',
        expected='actual randseed copy/publication/erasure, actual early_random return and guard mask/store, then original zone Frame reaches next unproduced VA/VM input',
        reject='importing another Bus state, supplying random output/zone return/VM inventory, treating compiler zero or synthetic entropy as native runtime',
        lifecycle='separate explicit first-use entropy FUNCTION COMPONENT; not recovered phase15 native startup',
        entropy=entropy.hex(),entropy_origin='caller-provided synthetic entropy, non-native',nonce=nonce,
        old_cases_reexecuted=0))
    source=q/'avd-communication-zone-phase/checkpoint.json.gz'
    old=parent.restore(kernel,source);im,code,rows,sizes,published,maximum=binding(kernel,q)
    bus=Bus(sizes['inner'],published,maximum);bus.memory=old['bus'].memory;before=dict(bus.memory)
    registers=dict(old['registers']);pending=copy.deepcopy(old['frame'])
    assert pending['pc']==B+0x81383e4
    assert not any(STACK<=a<END or SOURCE<=a<SOURCE+0x188 for a in before)
    stages=[];admissions=[];native=dict(old['native_frames'],native_missing_guard=copy.deepcopy(pending))
    run_target=executor()

    def admit(a,data,why):
        assert all(a+j not in bus.memory for j in range(len(data))),(hex(a),'existing recipient bytes')
        bus.memory.update({a+j:v for j,v in enumerate(data)})
        admissions.append(dict(address=a,size=len(data),bytes=data.hex(),source=why))

    def snapshot(name,r):
        value=dict(provenance=PROVENANCE,parent_checkpoint=str(source),frame=r['frame'],stop=r['stop'],
            registers=dict(registers),memory_delta=delta(before,bus.memory),
            caller_frame=old['caller_frame'],factory_frame=old['factory_frame'],
            native_frames=copy.deepcopy(native),stages=copy.deepcopy(stages),
            input_abi=dict(inherited=old['input_abi'],admissions=copy.deepcopy(admissions),
                synthetic_entropy=entropy.hex(),nonce=nonce,native_entropy_known=False,
                lifecycle='explicit fresh-first-use entropy function component',
                parent_component='explicit empty zone inventory plus actual SYSCTL15 phase writer'))
        save(out/name,value);return value

    def stage(name,frame,boundaries=()):
        path=out/(name+'.json.gz');bank=dict(registers)
        if path.exists():
            r=load(path);assert r['incoming_frame']==frame and r['registers_before']==bank
            written=set()
            for e in r['accesses']:
                if e['op']=='write':
                    put(bus.memory,e['address'],e['value'],e['width']);written.update(range(e['address'],e['address']+e['width']))
                else:
                    raw=e['value'].to_bytes(e['width'],'little')
                    assert all(a in written or bus.memory.get(a)==v for a,v in zip(range(e['address'],e['address']+e['width']),raw))
            assert all(code.get(t['pc'],b'').hex()==t['bytes']for t in r['trace'])
            registers.clear();registers.update(r['registers'])
        else:
            bus.accesses=[];r=run_target(code,frame,bus,registers,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(frame),registers_before=bank,accesses=copy.deepcopy(bus.accesses))
            save(path,r)
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']))
        snapshot('checkpoint.json.gz',r)
        print(json.dumps(dict(stage=name,count=r['retired_instructions'],stop=r['stop'])),flush=True)
        return r

    def immutable(r):
        s=r['stop']
        if s['kind']!='memory':return False
        a,n=s['address'],s['width']
        sections=[x for image in im.images for x in image['sections']if x['va']<=a and a+n<=x['va']+x['size']]
        special=(DRBG+0x140<=a and a+n<=DRBG+0x150)
        crypto_constant=any(lo<=a and a+n<=hi for lo,hi in (
            (B+0x79d83f0,B+0x79d8430),(B+0x7ad6620,B+0x7ad6760),(B+0x79c4000,B+0x79c4008)))
        if not special and not crypto_constant and not any(not x['zero_fill'] and x['segment']in('__TEXT','__TEXT_EXEC')for x in sections):return False
        # prng_ready lies in a descriptor-containing constant page but is mutable.
        if a<=B+0x79d83e8<a+n:return False
        data=bytearray(im.read(a,n));relocations=[]
        for field in (*crypto_fixup_fields(),DRBG+0x140):
            if not(field<a+n and a<field+8):continue
            f=im.fixup(field);value=f['target']
            if f['auth']:
                assert f['key']==0
                modifier=field if field==B+0x79c4000 else blend(field,f['diversity'])if f['addrdiv']else f['diversity']
                value=sign(value,modifier,IA)
            raw=value.to_bytes(8,'little')
            for p in range(max(a,field),min(a+n,field+8)):data[p-a]=raw[p-field]
            relocations.append(dict(field=field,fixup=f))
        for j,v in enumerate(data):
            if a+j in bus.memory:assert bus.memory[a+j]==v,(hex(a+j),'immutable overlap changed')
        j=0
        while j<n:
            if a+j in bus.memory:j+=1;continue
            k=j+1
            while k<n and a+k not in bus.memory:k+=1
            admit(a+j,bytes(data[j:k]),'target immutable declaration/fixup in recipient software PAC profile'+(' fresh erandom custom initializer'if special else ''))
            admissions[-1]['sections']=sections;admissions[-1]['relocations']=relocations
            j=k
        return True

    snapshot('native-guard-missing.json.gz',dict(frame=pending,stop=old['stop']))
    # These bytes are explicit initial conditions of the NEW first-use function
    # environment. They never replace any previously produced runtime field.
    for a,n,why in ((GUARD,8,'stack_protector.c __stack_chk_guard=0; explicit first-use function ABI'),
        (INIT,1,'early_random static init=0; explicit first-use function ABI'),
        (DRBG,0x140,'erandom state/info BSS; explicit first-use function ABI'),
        (SEED,32,'bootseed BSS; explicit first-use function ABI'),
        (B+0x79d83e8,4,'prng_ready=0; register_and_init_prng not executed in this function lifecycle')):
        raw=im.read(a,n);assert raw==bytes(n),(hex(a),raw.hex());admit(a,raw,why)
    admit(SOURCE,lab_entropy_args(entropy),'independent caller Args-shaped object; randseed prefix plus explicit64B synthetic entropy')
    # Output storage need not carry initialization bytes: actual writers define it.
    frame=copy.deepcopy(pending);frame.update(pc=COPY,sp=END-0x100)
    frame['x'][21]=SOURCE;frame['x'][30]=0x7fffa500
    r=stage('01-real-arm-init-Args-publisher',frame,(COPY_END,))
    index=0
    while immutable(r):
        index+=1;r=stage(f'02-publisher-immutable-{index:02}',r['frame'],(COPY_END,))
    assert r['stop']==dict(kind='component_boundary',pc=COPY_END),r['stop']
    frame=copy.deepcopy(pending);frame.update(pc=GUARD_ENTRY,sp=END-0x100)
    frame['x'][30]=0x7fffa500
    r=stage('03-real-guard-call-and-DRBG',frame,(GUARD_END,))
    index=0
    while immutable(r):
        index+=1;r=stage(f'04-DRBG-immutable-{index:02}',r['frame'],(GUARD_END,))
    if r['frame']['pc']==COUNTER and r['stop']['kind']=='system_register':
        snapshot('native-counter-missing.json.gz',r)
        assert 'cntvctss_el0'not in registers
        registers['cntvctss_el0']=nonce
        r=stage('05-explicit-single-software-nonce',r['frame'],(GUARD_END,))
        index=0
        while immutable(r):
            index+=1;r=stage(f'06-DRBG-immutable-{index:02}',r['frame'],(GUARD_END,))
        # A nonce sample is a single ABI input, not a persistent synthetic clock.
        registers.pop('cntvctss_el0',None)
    if r['stop']!=dict(kind='component_boundary',pc=GUARD_END):
        snapshot('checkpoint.json.gz',r);return
    snapshot('guard-produced.json.gz',r)
    r=stage('07-original-zone-consumer-after-guard',pending)
    index=0
    while immutable(r):
        index+=1;r=stage(f'08-consumer-immutable-{index:02}',r['frame'])
    snapshot('checkpoint.json.gz',r)
    return check_saved(kernel,out)


def check_saved(kernel,out):
    out=Path(out);s=load(out/'checkpoint.json.gz')
    # Always save target execution before independent semantic checks.
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),'-o',str(out/'communication_zone_entropy.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone_entropy.so').resolve()))
    class Reference(C.Structure):_fields_=[(k,C.c_ubyte*32)for k in('digest','key','value')]+[('random',C.c_ubyte*8)]
    lib.zone_random_reference.argtypes=[C.c_void_p,C.c_uint64,C.POINTER(Reference)]
    lib.zone_entropy_guard.argtypes=[C.c_uint64];lib.zone_entropy_guard.restype=C.c_uint64
    reference=Reference();entropy=bytes.fromhex(s['input_abi']['synthetic_entropy'])
    lib.zone_random_reference(entropy,s['input_abi']['nonce'],C.byref(reference))
    state=restore(kernel,out/'guard-produced.json.gz');m=state['bus'].memory
    raw=lambda a,n:bytes(m[a+j]for j in range(n))
    assert raw(SEED,32)==bytes(reference.digest)
    assert raw(DRBG+8,32)==bytes(reference.key)
    assert raw(DRBG+0x48,32)==bytes(reference.value)
    random=int.from_bytes(bytes(reference.random),'little')
    assert int.from_bytes(raw(GUARD,8),'little')==lib.zone_entropy_guard(random)
    assert raw(ARGS+0x74,64)==bytes(64) and raw(INIT,1)==b'\1'
    expected=parent.restore(kernel,s['parent_checkpoint'])['bus'].memory
    for a in s['input_abi']['admissions']:
        expected.update({a['address']+j:v for j,v in enumerate(bytes.fromhex(a['bytes']))})
    nonce_events=[];trace=[]
    for stage in s['stages']:
        r=load(out/(stage['name']+'.json.gz'));trace.extend(r['trace'])
        nonce_events.extend(e for e in r['architecture_events']if e.get('register')=='cntvctss_el0')
        for e in r['accesses']:
            if e['op']=='write':put(expected,e['address'],e['value'],e['width'])
    restored=restore(kernel,out/'checkpoint.json.gz')
    assert expected==restored['bus'].memory
    assert len(nonce_events)==1 and nonce_events[0]['value']==s['input_abi']['nonce']
    checks=dict(status='PASS',new_retired_instructions=sum(a['instructions']for a in s['stages']),
        independent_C_SHA256_HMAC_DRBG_guard_equal=True,real_Args_seed_erasure=True,
        guard_writer=B+0x814fe34,guard=lib.zone_entropy_guard(random),
        first_random=random,actual_early_random_init=1,software_nonce_samples_consumed=1,
        native_entropy_known=False,old_cases_reexecuted=0,
        full_RAM_restore_equal=True,restored_RAM_bytes=len(expected),
        stop=s['stop'],restore='communication_zone_entropy.restore(kernel, checkpoint.json.gz)')
    save(out/'checks.json',checks)
    return check_consumer_saved(kernel,out)


def check_consumer_saved(kernel,out):
    """New independent consumer check over saved target output; no guest replay."""
    out=Path(out);checks=load(out/'checks.json');s=load(out/'checkpoint.json.gz')
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),
        '-o',str(out/'communication_zone_entropy_consumer.so')],check=True)
    lib=C.CDLL(str((out/'communication_zone_entropy_consumer.so').resolve()))
    class Choice(C.Structure):
        _fields_=[('key',C.c_ubyte*32),('value',C.c_ubyte*32)]+[(k,C.c_uint64)for k in
            ('run_random','guard_random','mask','allocation_bytes')]+[(k,C.c_uint32)for k in('runs','pages','guards','lead_guard')]
    lib.zone_entropy_sparse_choice.argtypes=[C.c_void_p,C.c_uint64,C.c_uint32,C.POINTER(Choice)]
    state=restore(kernel,out/'checkpoint.json.gz');m=state['bus'].memory;f=state['frame']
    raw=lambda a,n:bytes(m[a+j]for j in range(n))
    number=lambda a,n:int.from_bytes(raw(a,n),'little')
    z=f['x'][19];choice=Choice()
    assert lib.zone_entropy_sparse_choice(bytes.fromhex(s['input_abi']['synthetic_entropy']),s['input_abi']['nonce'],number(z+0x38,2),C.byref(choice))==0
    assert raw(DRBG+8,32)==bytes(choice.key)and raw(DRBG+0x48,32)==bytes(choice.value)
    assert (choice.pages,choice.guards,choice.mask,choice.allocation_bytes)==(f['x'][24],f['x'][10],f['x'][26],f['x'][21])
    assert choice.runs==number(f['sp']+0xc0,4)and choice.lead_guard==number(f['sp']+0x94,4)
    assert f['x'][0]==choice.guard_random
    r=load(out/'07-original-zone-consumer-after-guard.json.gz')
    assert sum(t['pc']==B+0x8138680 for t in r['trace'])==2
    assert number(GUARD,8)==checks['guard'] and number(z+0x20,8)==0x787a80
    thread=parent.parent.parent.THREAD
    assert number(thread+0x1a8,4)==0
    assert number(parent.parent.LOCK,8)==0
    assert (number(z+0x80,4)>>16)&255==(number(z+0x80,4)>>24)&255
    assert all(B+0x79d3b50+j not in m for j in range(8))
    checks.pop('actual_PRNG_ready',None)
    checks.update(actual_early_random_init=number(INIT,1),actual_kernel_prng_ready=number(B+0x79d83e8,4),
        independent_C_consumer_choice_and_final_DRBG_equal=True,
        consumer_random_calls=2,runs=choice.runs,pages=choice.pages,guards=choice.guards,
        guard_mask=choice.mask,leading_guard=choice.lead_guard,VA_request_bytes=choice.allocation_bytes,
        same_active_expander=number(z+0x20,8),preemption=0,zone_ticket_unlocked=True,
        missing_native_zone_submap_index=f['x'][27])
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('kernel','results-root','output'):p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--entropy-hex',required=True)
    p.add_argument('--nonce',required=True,type=lambda x:int(x,0))
    p.add_argument('--first-use-component',action='store_true',required=True)
    run(**vars(p.parse_args()))
