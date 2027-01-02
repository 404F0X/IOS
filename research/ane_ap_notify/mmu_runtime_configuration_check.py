"""Check only cached reset-owned configuration targets; no parent replay."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_configuration as m
from mmu_runtime_unmap_check import original as prior_original

U=C.c_uint64
class Cell(C.Structure):_fields_=[('address',U),('value',U),('available',U)]
class Lifecycle(C.Structure):
    _fields_=[(name,U)for name in('requests','allocated','initialized','parent_slot','parent_descriptor','stop','vmalle')]


def aidr_component(args,lib,source):
    path=args.output/'aidr-component-checks.json'
    if path.exists():return m.pool.read(path)
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
    from unicorn import arm64_const as A
    words={int(pc,16):bytes.fromhex(word)for pc,word,_,_ in source['words']}
    cases=(0,4,8);pcs=tuple(range(0x9e2ac,0x9e2cc,4))
    inputs=dict(AIDR_values=list(cases),native_observation=False,
        MRS='explicit software architecture bank; original TST/CSET/STRB execute in Unicorn',
        words=[[hex(pc),words[pc].hex()]for pc in pcs],RAM_input='isolated DA000..DB000 CC storage',runtime_RAM_imported=False)
    m.pool.write(args.output/'aidr-component-inputs.json',inputs)
    targets=[]
    for value in cases:
        arch=m.Architecture([r for r in source['words']if int(r[0],16)in pcs]);arch.inputs['aidr_el1']=value
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        uc.mem_map(0x9e000,0x1000);uc.mem_map(0xda000,0x1000)
        uc.mem_write(0x9e2ac,b''.join(words[pc]for pc in pcs));uc.mem_write(0xda000,b'\xcc'*0x1000)
        uc.reg_write(A.UC_ARM64_REG_X9,0xda388);executed=[]
        def hook(machine,pc,size,_):
            executed.append(pc)
            if pc in arch.sites:
                word,mnemonic,op=arch.sites[pc];assert mnemonic=='mrs'and op=='x8, aidr_el1'
                machine.reg_write(A.UC_ARM64_REG_X8,arch.operation(pc,word,0,0));machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
        uc.hook_add(UC_HOOK_CODE,hook);uc.emu_start(0x9e2ac,0x9e2cc,count=8)
        assert executed==list(pcs)
        targets.append(dict(AIDR=value,RAM=bytes(uc.mem_read(0xda000,0x1000)).hex(),events=arch.events,
            original_scalar_words=6,software_MRS_words=2))
    m.pool.write(args.output/'aidr-component-targets.json',targets)
    lib.mmu_configuration_aidr.argtypes=[U,C.c_void_p]
    for target in targets:
        reference=(C.c_ubyte*0x1000).from_buffer_copy(b'\xcc'*0x1000)
        lib.mmu_configuration_aidr(target['AIDR'],reference)
        assert bytes(reference).hex()==target['RAM'],'C complete AIDR component RAM'
    result=dict(status='PASS_AIDR_MASK_ZERO_BIT2_BIT3',cases=len(cases),original_scalar_instructions=18,
        software_bank_MRS=6,C_complete_component_RAM=True,runtime_guest_replay=0,native_observation=False)
    m.pool.write(path,result);return result


def original(bus,arch,target,output):
    # The inherited CAS oracle's read of the pre-instruction value is a host
    # classification probe, not another guest translation attempt.
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function is m.boot.original:
            marker="    exec(compile(source,__file__+':original-words','exec'),namespace)"
            assert marker in text
            probe="            old=int.from_bytes(bus.physical(bus.translate(address,'r'),8),'little')"
            replacement="            probe_walks=bus.walk_count\\n"+probe+"\\n            bus.walk_count=probe_walks"
            text=text.replace(marker,"    source=source.replace("+repr(probe)+","+repr(replacement.replace('\\n','\n'))+")\n"+marker)
            # Two different original extent registrations enter the same
            # memset instruction/caller. Select the saved stack activation,
            # rather than stopping immediately at the earlier invocation.
            gate='if pc == final_pc and '
            scoped='if pc == final_pc and machine.reg_read(A.UC_ARM64_REG_SP)==int(expected_frame["sp"],16) and '
            text=text.replace(marker,'    source=source.replace('+repr(gate)+','+repr(scoped)+')\n'+marker)
            text=text.replace("if strict_error!=1:assert bus.walk_count==target_walks-architecture['walk_count']",
                "if strict_error!=1:assert bus.walk_count==target_walks-architecture['walk_count'],('walk attempts',bus.walk_count,target_walks-architecture['walk_count'])")
        return text
    inspect.getsource=source
    try:return prior_original(bus,arch,target,output)
    finally:inspect.getsource=previous


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');names=source['configuration_stages'];rows=[]
    assert names,'no saved new target'
    previous_report=p.read(args.output/'independent-checks.json')if(args.output/'independent-checks.json').exists()else{}
    passed={r['stage']:r for r in previous_report.get('stages',[])}if previous_report.get('status','').startswith('PASS')else{}
    targets=[p.read(args.output/(name+'.json.gz'))for name in names]
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));cfg=int(source['configuration_receiver'],16)
    component=aidr_component(args,lib,source)if'configuration_AIDR_input'in source else None
    fields=lib.bootstrap_configuration_initial;fields.argtypes=[C.c_void_p]*4+[U]
    allocate=lib.method_heap_lifetime_allocate;allocate.argtypes=[C.c_void_p,U,U,C.POINTER(U),U];allocate.restype=U
    lib.mmu_at_reference.argtypes=[C.POINTER(U),C.c_uint,U,C.POINTER(Cell),C.c_size_t,C.c_uint,C.c_uint,C.c_uint,C.c_uint,C.POINTER(U)]
    lib.bootstrap_configuration_query.argtypes=[U,C.c_uint];lib.bootstrap_configuration_query.restype=U
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,C.c_uint)
    lib.runtime_configuration_heap_map.argtypes=[U,U,Read,Read,Write,C.POINTER(Lifecycle)]
    for name,target in zip(names,targets,strict=True):
        if name in passed:
            rows.append(passed[name]);continue
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'];cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        row=dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,C_checks=[])
        initial=m.boot.unpack(target['initial_ram']);final=bus.bytes
        if name==names[0]:previous=None
        else:
            previous=targets[names.index(name)-1]
            assert previous['frame']==target['initial_frame']
            old=m.boot.unpack(previous['ram_overlay']);assert all(initial[a]==b for a,b in old.items())
            extra=set(initial)-set(old)
            if extra:
                admissions=[r for r in source.get('configuration_backing_inputs',[])if'-backing-'+r['VA'][2:]in name]
                assert len(admissions)==1
                admission=admissions[0];start=int(admission['physical_start'],16)
                assert extra==set(range(start,start+admission['size']))-set(old)
                assert all(initial[a]==0xcc for a in extra)
                row['storage_input']=dict(bytes=len(extra),poison='cc',native_capacity_observation=False)
        if target['configuration_phase']==1 and target['initial_frame']['pc']=='0x1cb6c'and target['frame']['pc']=='0x1cc28':
            def region(ram,address,size):return bytes(ram[address+j]for j in range(size))
            # This stage input is the completed actual base constructor, not
            # another component's object or this stage's final object.
            seed=region(initial,cfg,0x2a8);buffer=(C.c_ubyte*0x2a8)()
            raw=args.payload.read_bytes();image=p.macho(raw)
            counts=p.read_va(raw,image['segments'],0xb02d0,16);owner=p.read_va(raw,image['segments'],0xb02e0,16)
            cookie=int.from_bytes(region(initial,0xd9ce8,8),'little')
            fields(buffer,seed,counts,owner,cookie)
            assert bytes(buffer)==region(final,cfg,0x2a8),'C complete configuration field prefix'
            row['C_checks'].append(dict(kind='complete680B configuration field prefix',configuration=hex(cfg)))
            heap=(C.c_ubyte*0x1000).from_buffer_copy(region(initial,0xd8900,0x1000))
            head=U(int.from_bytes(region(initial,0x50add0,8),'little'))
            vm=allocate(heap,0xd8900,0x1000,C.byref(head),0x78)
            actual_vm=int.from_bytes(region(final,0x508718,8),'little');assert vm==actual_vm
            row['C_checks'].append(dict(kind='native first VM allocation pointer',VM=hex(vm),request=0x78))
        new_events=target['architecture']['events'][len(target['initial_architecture']['events']):]
        at_events=[event for event in new_events if event['mnemonic']=='at']
        if at_events:
            # Use this stage's own initial physical table bytes and register
            # bank. Configuration query is readonly and does not remap it.
            bus.bytes=initial;arch.restore(target['initial_architecture'])
            inputs=arch.inputs;values=arch.values;profile=inputs['mmu_at_profile']
            registers=(U*4)(*(values.get(key,inputs.get(key))for key in ('sctlr_el1','tcr_el1','ttbr0_el1','mair_el1')))
            for event in at_events:
                va=int(event['va'],16);table=registers[2]&0x0000ffffffffff80;cells=[]
                for level,shift in enumerate((36,25,14)):
                    slot=table+8*((va>>shift)&(2047 if level else 15))
                    descriptor=int.from_bytes(bus.physical(slot,8),'little');cells.append(Cell(slot,descriptor,255))
                    table=descriptor&0x0000ffffffffc000
                    if descriptor&3!=3:break
                array=(Cell*len(cells))(*cells);par=U()
                assert lib.mmu_at_reference(registers,15,va,array,len(cells),1,
                    profile['ns_unknown_bit'],profile['success_impl_bit10'],profile['fault_impl_high16'],C.byref(par))==0
                assert par.value==int(event['par_el1'],16)
                if target['configuration_phase']==1:
                    assert va==lib.bootstrap_configuration_query(0x3b29c,14)
                row['C_checks'].append(dict(kind='own physical descriptors produce actual VM-query PAR',VA=hex(va),PAR=hex(par.value)))
        if target['initial_frame']['pc']=='0x95d0c':
            expected=dict(initial);bus.bytes=expected;arch.restore(target['initial_architecture']);errors=[];writes=[]
            def read(va,width):
                try:return int.from_bytes(b''.join(bus.physical(bus.translate(va+j,'r'),1)for j in range(width)),'little')
                except Exception as exc:errors.append(('read',hex(va),str(exc)));return 0
            def physical(pa,width):
                try:return int.from_bytes(bus.physical(pa,width),'little')
                except Exception as exc:errors.append(('physical',hex(pa),str(exc)));return 0
            def write(va,value,width):
                try:
                    for j,b in enumerate(value.to_bytes(width,'little')):
                        pa=bus.translate(va+j,'w');assert pa in expected;expected[pa]=b;writes.append(pa)
                except Exception as exc:errors.append(('write',hex(va),str(exc)))
            lifecycle=Lifecycle()
            assert lib.runtime_configuration_heap_map(arch.values['ttbr0_el1'],0x50c0d0,Read(read),Read(physical),Write(write),C.byref(lifecycle))==0
            assert not errors,errors
            assert all(expected[a]==final[a]for a in set(writes)),'C recursive mapper table bytes and page inventory'
            domain=target['architecture']['translation_domain'];old_domain=target['initial_architecture']['translation_domain']
            requests=domain['requests'][len(old_domain['requests']):]
            assert len(requests)==lifecycle.requests and all(r['status']=='complete'for r in requests)
            assert sum(bool(r.get('all_VA'))for r in requests)==lifecycle.vmalle
            row['C_checks'].append(dict(kind='complete recursive new-heap mapping table projection and page inventory',
                written_bytes=len(set(writes)),allocated=lifecycle.allocated,initialized=lifecycle.initialized,
                TLBI_requests=lifecycle.requests,VMALLE1IS=lifecycle.vmalle,all_complete=True))
        rows.append(row)
    parent=p.read(args.parent/'checks.json');assert parent['status'].startswith('PASS'),parent['status']
    last=targets[-1]
    report=dict(status='PASS_RESET_OWNED_CONFIGURATION_BOUNDARY',stages=rows,
        new_original_instructions=sum(row['instructions']for row in rows),
        new_bound_words=len({r[0]for r in source['words']}-{r[0]for r in p.read(args.parent/'source.json')['words']}),
        configuration=hex(cfg),configuration_phase=source['configuration_phase'],parent_status=parent['status'],
        parent_guest_replay=0,new_RAM_inputs=len(source.get('configuration_backing_inputs',[])),new_architecture_inputs=int('configuration_AIDR_input'in source),allocation_return_services=0,
        AIDR_component=component,
        raw_heap_backing_input_bytes=sum(r['admitted_bytes']for r in source.get('configuration_backing_inputs',[])),
        cold_file_constant_input_bytes=sum(r['size']for r in source.get('configuration_constant_inputs',[])),
        C_scope='configuration680B field prefix, first VM allocation pointer, own-table AT queries, complete new-heap recursive mapper table bytes/page inventory; other fields/allocations/stack/CPU/full RAM checked with original Unicorn',
        C_checks=sum(len(row['C_checks'])for row in rows),pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']),
        target_cached_before_check=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);p.write(args.output/'checks.json',report)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({k:v for k,v in report.items()if k not in('stages','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-heap'),('output','../../ane-mmu-runtime-configuration')]:p.add_argument('--'+key,type=Path,default=Path(default))
    check(p.parse_args())
