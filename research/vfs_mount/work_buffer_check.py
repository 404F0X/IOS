"""One new allocator producer and one guarded allocation caller; no old replay."""
from work_buffer import *

def continuation():
    path=OUT/'checks.json';report=json.loads(path.read_text())
    assert not report.get('formatter_continued'),'saved formatter successor exists'
    with gzip.open(report['checkpoint'],'rt')as stream:data=json.load(stream)
    n,o=restore(data),restore(data)
    assert n[2].pc==B+0x84979f8
    row=compare_root('real-formatter-putc-to-first-name-allocation',n,o,B+0x8085140)
    report['checks'].append(row);report['formatter_continued']=True
    first=save('first-heap-name-ready',n,data)
    f=n[2]
    report['first_name_request']=dict(pc=hex(f.pc),x0=hex(f.x[0]),x1=f.x[1],x2=f.x[2],
        error=f.error,detail=hex(f.detail),checkpoint=str(first))
    if f.pc==B+0x8085140 and not f.error:
        report['first_name_request']['name_address']=hex(f.sp+0x50)
        report['first_name_request']['name']=n[0].read_backing(f.sp+0x50,10).hex()
        row=compare_root('real-first-heap-name-allocation-resource',n,o,RETURN)
        report['checks'].append(row)
    final=save('allocator-resource-successor',n,data,work_protocol=protocol())
    report.update(checkpoint=str(final),new_original_instructions=sum(r['original_instructions']for r in report['checks']),
        endpoint=hex(f.pc),error=f.error,detail=hex(f.detail),protocol=protocol(),
        producer_returned=f.pc==RETURN and not f.error,
        resume_policy='Only resume pending_request on this Bus after real allocator publication and inventory; do not replace c4000 in paused free Frame.')
    if f.pc==B+0x80851c4 and f.error:
        report['next_resource']=dict(pc=hex(f.pc),address=hex(f.detail),zone=hex(B+0xab61000),
            permanent_head=hex(val(n[0],B+0xab6109c,4)),preemption=val(n[0],THREAD+0x1a8,4),
            ticket=hex(val(n[0],B+0xab61080,4)),
            origin='research/apfs_pageout/spec_check.py:49-53 finite page/head/stat/metadata ABI',
            required='real permanent-zone page inventory and its matching metadata; no cold row insertion')
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','first_name_request','endpoint','error','detail','checkpoint')},indent=2))

def exercise():
    path=OUT/'checks.json';assert not path.exists(),'saved new paths already exist'
    checks=[]
    n,data=allocation_caller();o,_=allocation_caller()
    checks.append(compare_root('actual-work-allocation-caller-missing-view-producer',n,o,RETURN))
    missing=save('allocation-caller-needs-produced-view',n,data)
    consumer=dict(pc=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),checkpoint=str(missing))
    del n,o;gc.collect()
    n,data=bootstrap();o,_=bootstrap()
    before=save('allocator-startup-input',n,data)
    checks.append(compare_root('real-kalloc-startup-to-first-name-allocation',n,o,B+0x8085140))
    first=save('first-heap-name-allocation',n,data)
    first_request=dict(pc=hex(n[2].pc),x0=hex(n[2].x[0]),x1=n[2].x[1],x2=n[2].x[2],
        error=n[2].error,detail=hex(n[2].detail),checkpoint=str(first))
    if n[2].pc==B+0x8085140 and not n[2].error:
        checks.append(compare_root('real-first-heap-name-allocation-resource',n,o,RETURN))
    final=save('allocator-resource-boundary',n,data,work_protocol=protocol())
    report=dict(result='PASS',scope='NEW_RECONSTRUCTION',checks=checks,
        new_original_instructions=sum(r['original_instructions']for r in checks),
        consumer=consumer,first_name_request=first_request,checkpoint=str(final),
        producer_input=str(before),endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        protocol=protocol(),work_allocation_history='old c4000 free element supplied by finite fixture',
        old_free_checkpoint_retained=str(OLD_FREE),new_work_pointer_produced=False,
        erofs_executed=False,old_wakeup_returned=False,old_checks_reexecuted=False)
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','consumer','first_name_request','endpoint','error','detail','checkpoint')},indent=2))

if __name__=='__main__':
    if os.environ.get('WORK_BUFFER_PHASE')=='continue':continuation()
    else:exercise()
