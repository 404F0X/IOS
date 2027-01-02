"""Independent C algorithms and original words for saved region stages."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_regions as m
import mmu_runtime_arena as original_code


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');U=C.c_uint64
    component=args.output/'original-CPU-profile.json'
    if component.exists():cpu_component=p.read(component)
    else:
        cpu_component=m.original_cpu_profile(source['words'],int(source['EL_profile']['value'],16),
            int(source['DAIF_profile']['reset_value'],16),0)
        p.write(component,cpu_component)
    first=p.read(args.output/'actual-CurrentEL-SPSel-DAIF-boundary.json.gz')
    history=m.Architecture(source['words']);history.restore(first['architecture'])
    derived_daif=history.declare_reset_daif(int(source['DAIF_profile']['reset_value'],16))
    assert derived_daif==int(cpu_component['DAIF'],16)==int(source['DAIF_profile']['at_declaration'],16)
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,C.c_uint)
    lib.rtkit_regions_reference.argtypes=[C.c_uint,C.c_void_p,U,U,U,U,U,Read,Write,C.c_void_p]
    phases=[('actual-CurrentEL-SPSel-DAIF-boundary',0),('actual-runtime-page-regions',1)]
    bound=args.output/'actual-runtime-bound-page-region-return.json.gz'
    if bound.exists():phases.append(('actual-runtime-bound-page-region-return',2))
    if(args.output/'actual-runtime-after-regions.json.gz').exists():phases.append(('actual-runtime-after-regions',3))
    rows=[]
    for name,phase in phases:
        target=p.read(args.output/(name+'.json.gz'));saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert target['frame']==saved['frame']
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            # This saved historical Frame stopped before a5028 was bound.
            # Keep that original fetch boundary even though the final source
            # now includes the common epilogue for the next saved stage.
            omitted=None
            if target['error']==2 and int(target['frame']['pc'],16)==0xa5028:
                omitted=bus.code.pop(0xa5028,None)
            try:result,observed=original_code.original(bus,arch,target,args.output/(name+'-pcs.gz'))
            finally:
                if omitted is not None:bus.code[0xa5028]=omitted
            oracle=dict(result=result,observed=observed,historical_unbound_epilogue=omitted is not None)
            p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay']);expected=dict(initial)
        failures=[];writes=[]
        @Read
        def read(address,width):
            try:
                data=[]
                for va in range(address,address+width):
                    pa=bus.translate(va,'r')
                    if pa in expected:data.append(expected[pa])
                    else:
                        assert pa not in bus.bytes,('C attempted future RAM read',hex(va),hex(pa))
                        data.extend(bus.physical(pa,1))
                return int.from_bytes(bytes(data),'little')
            except Exception as exc:failures.append(('read',hex(address),width,repr(exc)));return 0
        @Write
        def write(address,value,width):
            try:
                assert width in (4,8)
                for j,b in enumerate(value.to_bytes(8,'little')[:width]):
                    pa=bus.translate(address+j,'w');assert pa in expected
                    expected[pa]=b
                writes.append((hex(address),width))
            except Exception as exc:failures.append(('write',hex(address),width,repr(exc)))
        initial_regs=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));output=(U*34)()
        current_el=arch.inputs['currentel'];spsel=arch.values['spsel'];daif=arch.values.get('daif',0)
        status=lib.rtkit_regions_reference(phase,initial_regs,int(target['initial_frame']['sp'],16),int(target['initial_frame']['nzcv'],16),
            current_el,spsel,daif,read,write,output)
        assert not failures,failures[:3]
        assert status==0,(name,status)
        # A fresh source already binds the common epilogue and stage2 returns
        # directly. Historical targets retain its separate four-word stage.
        if phase==1 and int(target['frame']['pc'],16)==0x9d7e4:
            intermediate=(U*31)(*list(output)[:31])
            status=lib.rtkit_regions_reference(2,intermediate,output[31],output[32],current_el,spsel,daif,read,write,output)
            assert status==0 and not failures
        if list(output)[:31]!=list(frame.x):
            raise AssertionError((name,'C GPR differences',[(i,hex(a),hex(b))for i,(a,b)in enumerate(zip(list(output)[:31],frame.x))if a!=b]))
        assert list(output)[31:]==[frame.sp,frame.nzcv,frame.pc],(name,'C SP/NZCV/PC',list(output)[31:],[frame.sp,frame.nzcv,frame.pc])
        assert expected==final==bus.bytes,(name,'C complete physical RAM')
        assert target['initial_frame']['q']==target['frame']['q']
        assert target['architecture']['values']==target['initial_architecture']['values']
        assert target['mmio_writes']==target['initial_architecture']['mmio_writes']
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,
            C_complete_RAM_Frame_equal=True,C_write_transactions=len(writes)))
    final=p.read(args.output/'checkpoint.json.gz');ram=m.boot.unpack(final['ram_overlay'])
    # These are result summaries, read only after the independent algorithm
    # has generated and compared the complete mutable state.
    def result_value(address,n=8):return int.from_bytes(bytes(ram[address+j]for j in range(n)),'little')
    buckets=[dict(index=i,type=result_value(0x50bfb0+i*32,4),base_page=result_value(0x50bfb8+i*32),
        span_pages=result_value(0x50bfc0+i*32),head=hex(result_value(0x50bfc8+i*32)))for i in range(9)if result_value(0x50bfc0+i*32)]
    report=dict(status='PASS_ORIGINAL_PAGE_REGIONS_AND_MAPPING_CALLER_BOUNDARY',new_original_instructions=sum(r['instructions']for r in rows),
        new_isolated_CPU_component_instructions=cpu_component['new_component_instructions'],CPU_component=cpu_component,
        derived_DAIF=hex(derived_daif),stages=rows,parent_guest_replay=0,new_RAM_inputs=0,
        C_algorithms='interval buckets; inventory pop; circular-list insert; bounds extension; serial CAS owner acquire/release; caller argument production',
        buckets=buckets,free_head=hex(result_value(0x50aad0)),lock_value=hex(result_value(0x50aad8)),
        pending=dict(pc=final['frame']['pc'],error=final['error'],detail=final['detail']),
        zero_guest_diagnostic_skipped='actual-runtime-page-region-return',C_command=command,restore_equal=True)
    p.write(args.output/'independent-checks.json',report);p.write(args.output/'checks.json',report)
    final['check']=report;p.write(args.output/'checkpoint.json.gz',final)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-regions')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
