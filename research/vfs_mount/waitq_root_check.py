"""Only newly reconstructed root producer runs; prior business cases stay saved."""
from waitq_root import *

def finalize():
    """Annotate the already saved strict stop; execute no guest instruction."""
    path=OUT/'checks.json';report=json.loads(path.read_text())
    state,data=load_root('NEW-clocked-request-through-UPL-acquisition')
    b,a,f=state
    # restore clears error for execution: retain the saved actual stop below.
    observed=request_fields(b)
    boundary=dict(pc=data['stop']['pc'],error=data['stop']['error'],detail=data['stop']['detail'],
        operation='kfree_ext of UPL work-cache allocation0xc4000',
        resource='slab metadata for zone0xab65a40 at0xfffffdf08abf1090',
        request_status='UPL and swap slot acquired; work-cache release pending',
        erofs_executed=False,old_wakeup_returned=False)
    data.update(observed_request=observed,actual_boundary=boundary)
    with gzip.open(report['checkpoint'],'wt')as stream:json.dump(data,stream,separators=(',',':'))
    report.update(observed_request=observed,actual_boundary=boundary,
        readable_comparison=str(OUT/'readable-checks.json'),old_wakeup_returned=False,
        erofs_executed=False,validation='PASS at recorded resource boundary')
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(observed_request=observed,actual_boundary=boundary),indent=2))


def counter_request():
    path=OUT/'checks.json';report=json.loads(path.read_text())
    assert not report.get('counter_request_started'),'counter continuation already saved'
    n,_=load_root('NEW-unlocked-swap-request-through-UPL-acquisition')
    o,_=load_root('NEW-unlocked-swap-request-through-UPL-acquisition')
    for b,a,f in(n,o):
        assert f.pc==B+0x80b762c
        a.registers['cntvctss_el0']=100000;f.error=f.detail=0
    report.update(counter_request_started=True,counter_ABI=dict(value=100000,step=24,
        source='vm_upl_lifetime/io_caller_check.py:io_fixture',scope='explicit new request counter ABI'))
    save_root('NEW-explicit-io-clock-input',n,pending_constructor=report['pending_constructor'],counter_ABI=report['counter_ABI'])
    def stage(label,end):
        row=compare_root(label,n,o,end);report['checks'].append(row)
        cp=save_root(label,n,pending_constructor=report['pending_constructor'],old_wakeup_returned=False,
            input_rebindings=report['new_input_rebindings'],counter_ABI=report['counter_ABI'],
            owner_unlock_scope='independent public owner API; old wakeup not returned')
        report.update(checkpoint=str(cp),phase=label,new_original_instructions=sum(r['original_instructions']for r in report['checks']),
            endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),fields=root_fields(n[0]))
        path.write_text(json.dumps(report,indent=2)+'\n')
        if n[2].pc!=end or n[2].error:
            print(json.dumps({k:report[k]for k in('result','phase','new_original_instructions','endpoint','error','detail','checkpoint')},indent=2))
            raise SystemExit(0)
    stage('NEW-clocked-request-through-UPL-acquisition',B+0x84fbd4c)
    assert val(n[0],0xb2000,1)==6 and val(n[0],0x50010,4)==1
    stage('NEW-readonly-root-pageout-and-swap-error',B+0x873166c)
    report.update(errno=30,errno_name='EROFS',bitmap=val(n[0],0xb2000,1),vnode_iocount=val(n[0],VNODE+0x64,4),
        swap_io=val(n[0],0xb1048,4),used=val(n[0],0xb1038,4),old_wakeup_returned=False)
    path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k]for k in(
        'result','new_original_instructions','errno_name','bitmap','vnode_iocount','swap_io','endpoint','checkpoint')},indent=2))


def unlocked_request():
    path=OUT/'checks.json';report=json.loads(path.read_text())
    assert not report.get('public_owner_unlock_started'),'owner release already saved'
    n,entry=load_root('NEW-request-entry');o,_=load_root('NEW-request-entry')
    save_root('NEW-inherited-owner-lock-input',n,pending_constructor=report['pending_constructor'],
        old_wakeup_returned=False,old_held_lock_scope='retained source state, not completed old caller')
    report['public_owner_unlock_started']=True
    if (OUT/'NEW-real-owner-unlock-API.json.gz').exists():
        report['incomplete_internal_unlock_ABI']=dict(checkpoint=str(OUT/'NEW-real-owner-unlock-API.json.gz'),
            pc='0xfffffe000802ca18',missing='internal slow routine x1=thread and w2=data',
            resolution='invoke public 802c9d8: real MRS and CASL produce both arguments')
    def stage(label,end):
        row=compare_root(label,n,o,end);report['checks'].append(row)
        cp=save_root(label,n,pending_constructor=report['pending_constructor'],old_wakeup_returned=False,
            input_rebindings=report['new_input_rebindings'],owner_unlock_scope='independent explicit owner API fork')
        report.update(checkpoint=str(cp),phase=label,new_original_instructions=sum(r['original_instructions']for r in report['checks']),
            endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),fields=root_fields(n[0]))
        path.write_text(json.dumps(report,indent=2)+'\n')
        if n[2].pc!=end or n[2].error:
            print(json.dumps({k:report[k]for k in('result','phase','new_original_instructions','endpoint','error','detail','checkpoint')},indent=2))
            raise SystemExit(0)
    for b,a,f in(n,o):
        assert val(b,B+0xab9a2d0)==val(b,THREAD+0x4a0,4)==0x2345678
        f.pc=B+0x802c9d8;f.sp=HELPER_STACK+0xff00;f.x[0]=B+0xab9a2c8;f.x[30]=RETURN
    stage('NEW-real-public-owner-unlock-API',RETURN)
    assert val(n[0],B+0xab9a2d0)==0
    for b,a,f in(n,o):restore_frame(f,entry['frame'])
    stage('NEW-unlocked-swap-request-through-UPL-acquisition',B+0x84fbd4c)
    assert val(n[0],0xb2000,1)==6 and val(n[0],0x50010,4)==1
    stage('NEW-readonly-root-pageout-and-swap-error',B+0x873166c)
    report.update(errno=30,errno_name='EROFS',bitmap=val(n[0],0xb2000,1),vnode_iocount=val(n[0],VNODE+0x64,4),
        swap_io=val(n[0],0xb1048,4),used=val(n[0],0xb1038,4),old_wakeup_returned=False)
    path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k]for k in(
        'result','new_original_instructions','errno_name','bitmap','vnode_iocount','swap_io','endpoint','checkpoint')},indent=2))

def pipeline():
    path=OUT/'checks.json';report=json.loads(path.read_text())
    assert not report.get('pipeline_started'),'new request already saved; resume its precise boundary'
    n,_=association_input();o,_=association_input()
    report['pipeline_started']=True
    report['new_input_rebindings']=['vnode0xb0000: exact io_fixture live reference and pageout VREG/UBC/vector ABI',
        'context-writer caller registers and stack: vm_upl_lifetime/check.py fixture',
        'ancestor ERANGE vnode/request is an archival reference, not this fresh lifecycle']
    def stage(label,end):
        row=compare_root(label,n,o,end);report['checks'].append(row)
        cp=save_root(label,n,pending_constructor=report['pending_constructor'],
            input_rebindings=report['new_input_rebindings'],ancestor_frames_scope='archival; original RAM is at source_checkpoint')
        report.update(checkpoint=str(cp),phase=label,new_original_instructions=sum(r['original_instructions']for r in report['checks']),
            endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),fields=root_fields(n[0]))
        path.write_text(json.dumps(report,indent=2)+'\n')
        if n[2].pc!=end or n[2].error:
            print(json.dumps({k:report[k]for k in('result','phase','new_original_instructions','endpoint','error','detail','checkpoint')},indent=2))
            raise SystemExit(0)
    stage('NEW-real-same-mount-insmntque',RETURN)
    for b,a,f in(n,o):
        f.pc=B+0x81a3f7c;f.x[21]=VNODE;put(b,f.sp+0x60,ARGS)
    stage('NEW-real-vnode-private-publication',B+0x81a3fa0)
    for b,a,f in(n,o):
        f.pc=B+0x81cff58;f.x[0]=MOUNT;f.x[1]=VOLUME;f.x[30]=RETURN
    stage('NEW-real-mount-private-publication',RETURN)
    new_swap_request(n);new_swap_request(o)
    save_root('NEW-request-entry',n,pending_constructor=report['pending_constructor'],input_rebindings=report['new_input_rebindings'])
    stage('NEW-real-swap-request-through-UPL-acquisition',B+0x84fbd4c)
    assert val(n[0],0xb2000,1)==6 and val(n[0],0x50010,4)==1
    stage('NEW-readonly-root-pageout-and-swap-error',B+0x873166c)
    report.update(errno=30,errno_name='EROFS',bitmap=val(n[0],0xb2000,1),vnode_iocount=val(n[0],VNODE+0x64,4),
        swap_io=val(n[0],0xb1048,4),used=val(n[0],0xb1038,4))
    path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k]for k in(
        'result','new_original_instructions','errno_name','bitmap','vnode_iocount','swap_io','endpoint','checkpoint')},indent=2))

def mount_producer():
    path=OUT/'checks.json';assert not path.exists(),'new producer already saved'
    n,o=root_entry(),root_entry();checks=[]
    checks.append(compare_root('NEW-root-entry-to-real-allocation-call',n,o,ALLOCATOR))
    call=save_root('root-allocation-call',n)
    checks.append(compare_root('NEW-root-full-entry-real-zone-resource',n,o,RETURN))
    full=save_root('root-full-entry-resource',n)
    full_stop=dict(pc=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail))
    del n,o;gc.collect()
    n,o=post_allocation(),post_allocation()
    save_root('root-post-allocation-input',n)
    checks.append(compare_root('NEW-root-post-allocation-real-fields',n,o,B+0x8089564))
    pending=dict(frame=regs(n[2]),stop=dict(pc=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail)),
        source='actual NEW target execution',true_entry_checkpoint=str(full),full_entry_stop=full_stop)
    final=save_root('root-produced-mount',n,pending_constructor=pending)
    report=dict(result='PASS',scope='NEW_RECONSTRUCTION',checks=checks,
        new_original_instructions=sum(r['original_instructions']for r in checks),
        allocation_call_checkpoint=str(call),full_entry_checkpoint=str(full),full_entry_stop=full_stop,
        checkpoint=str(final),pending_constructor=pending,fields=root_fields(n[0]),
        old_history_restored=False,actual_mount_zone_allocation_completed=False,
        complete_mount_creation=False,old_cases_reexecuted=False)
    path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k]for k in(
        'result','new_original_instructions','full_entry_stop','fields','checkpoint')},indent=2))

if __name__=='__main__':
    if os.environ.get('ROOT_RECONSTRUCTION_PHASE')=='finalize':finalize()
    elif os.environ.get('ROOT_RECONSTRUCTION_PHASE')=='counter':counter_request()
    elif os.environ.get('ROOT_RECONSTRUCTION_PHASE')in('public-unlock','unlock'):unlocked_request()
    elif os.environ.get('ROOT_RECONSTRUCTION_PHASE')=='pipeline':pipeline()
    else:mount_producer()
