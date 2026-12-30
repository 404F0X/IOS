"""Enter proc/task sizing with the actual saved CPU-policy frame.

Bring the policy outputs, registers and stack across the two checkpoint
formats. Keep the APFS allocator, serialized CPU and thread as the explicit
software service environment. Compare to the isolated proc/task run.
"""
import argparse
from pathlib import Path

from apfs_nx_task_check import (ACTORS,ALLOC,B,KC,KERNEL_TASK,KERNPROC,LIVE,
    PROC_SIZE,PROC_ZONE,RESERVED,SLOT,START,STATS,TASK_CREATE,TASK_SIZE,
    TOTAL_SIZE,ZONE,ZONE_CREATE,compressed,image,inputs,load,memory,parent,
    save,select,stop,supply_slot,value)

POLICY=((0xab9a9b4,4),(0xab56968,12),(0xab56a48,1),(0xab56a50,8),
    (0xab2c768,4),(0xab2c760,4),(0xab56988,12),(0xab56998,24))
MAXMEM=B+0xaba2ac0


def splice(c,prior):
    f=prior['frame'];sp=int(f['sp'],0)
    assert int(f['pc'],0)==START and not f['error']
    assert prior['check']['uncommitted_footprint_callback_preserved']
    old=memory(c['blocks'])
    assert value(old,MAXMEM)==prior['max_mem_component_input']['value']
    left,right=next((int(p['address'],0),int(p['end'],0)) for p in prior['output_extents']
        if int(p['address'],0)<=sp<int(p['end'],0))
    assert left<=sp-0x800 and sp+48<=right
    spans=[(left,right)]+[(B+a,B+a+n) for a,n in POLICY]
    rows={}
    for part in prior['memory']:
        addr=int(part['address'],0)
        end=addr+len(part['data_hex'])//2
        for start,until in spans:
            lo,hi=max(start,addr),min(until,end)
            if lo<hi:rows.update(enumerate(bytes.fromhex(part['data_hex'][2*(lo-addr):2*(hi-addr)]),lo))
    for start,until in spans:
        assert all(p not in old for p in range(start,until))
        if start==left:
            # Only previously unwritten stack output space gets scratch fill.
            data=bytes(rows.get(p,0xcc) for p in range(left,right))
        else:
            data=bytes(rows[p] for p in range(start,until))
        c['blocks'].append(dict(address=start,data=data.hex()))
    guard=prior['stack_guard_ABI']
    parent.dictionary.replace(c,int(guard['address'],0),8,int(guard['value'],0))
    c.update(entry=START,sp=sp,registers=[int(r,0) for r in f['x']],
        initial_q=f['q'],initial_nzcv=int(f['nzcv'],0)<<28)
    c['task_policy_join']=dict(saved_stack_bytes=sum(left<=a<right for a in rows),
        stack_bounds=[left,right],pending_footprint_callback=True,
        environment='policy GPR/SIMD/NZCV, SP, guard and outputs, APFS single CPU thread and allocator')
    return c['task_policy_join']


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    seed=memory(load(args.reserved)['blocks'])
    for name in ('vm','8g'):
        prior=load(args.policy/name/'checkpoint.json.gz')
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        for c in cases.values():
            inputs(c,k,seed,scratch=False)
            join=splice(c,prior)
        root=args.output/name
        sized=stop(root,'size',cases,words,k,ZONE_CREATE)
        for c in cases.values():
            assert c['registers'][:5]==[B+0x7051135,3488,0x2000001,24,0]
        zone=stop(root,'zone',cases,words,k,ALLOC)
        for c in cases.values():supply_slot(c)
        published=stop(root,'publish',cases,words,k,TASK_CREATE)
        for a,c in cases.items():
            expected=load(args.isolated/name/f'publish-{a}.json.gz')
            orig=memory(expected['blocks']);m=memory(c['blocks'])
            for address,length in ((SLOT,3488),(ZONE,192),(STATS,32),(PROC_SIZE,8),
                    (TASK_SIZE,8),(TOTAL_SIZE,8),(KERNEL_TASK,8),(KERNPROC,8),(PROC_ZONE,8)):
                assert all(m[address+j]==orig[address+j] for j in range(length)),hex(address)
            assert c['registers'][:8]==expected['registers'][:8] and c['sp']==int(prior['frame']['sp'],0)
            assert value(m,c['sp']+8)==value(m,KERNEL_TASK)==SLOT+1856
            assert value(m,c['sp'],5)==0
            compressed(root/f'{a}.json.gz',c)
        reports[name]=dict(join=join,sized=sized,zone=zone,published=published,
            max_mem=value(m,MAXMEM),warning=value(m,B+0xab56970,4),
            task=hex(value(m,KERNEL_TASK)),sp=hex(c['sp']),matching_object_bytes=3488,
            matching_zone_and_stats_bytes=224,matching_publication_slots=6)
        print(name,reports[name]['warning'],reports[name]['task'],hex(c['sp']),flush=True)
    status='PASS_APFS_NX_TASK_JOIN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False,
        boot_command_line='empty software control',native_footprint_committed=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--policy',type=Path,default=LIVE.parent/'typed-task-cpumon')
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-dk')
    p.add_argument('--isolated',type=Path,default=LIVE/'apfs-nx-task')
    p.add_argument('--reserved',type=Path,default=RESERVED)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-task-join')
    run(p.parse_args())
