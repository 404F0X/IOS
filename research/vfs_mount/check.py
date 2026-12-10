"""New real mount-list producer and same-object unlink comparisons."""
from association import *


def exercise():
    results=[]
    for iterating in (False,True):
        label='iterating' if iterating else 'ordinary'
        n=initial(iterating=iterating);o=initial(iterating=iterating)
        before=association_state(n[0]);start=len(n[0].log)
        results.append(compare(label+'-insert',n,o,RETURN))
        inserted=association_state(n[0]);head=0x60 if iterating else 0x40
        assert n[2].pc==RETURN and val(n[0],MOUNT+head)==VNODE
        assert val(n[0],MOUNT+head+8)==VNODE+0x20
        assert val(n[0],VNODE+0x28)==MOUNT+head
        assert inserted['vnode_hold']==before['vnode_hold']+1
        assert inserted['mount_count']==before['mount_count']+1
        assert inserted['preemption']==before['preemption']
        dump(label+'-inserted-state',*n)
        (OUT/(label+'-insert-effects.json')).write_text(json.dumps(n[0].log[start:],indent=2)+'\n')
        enter(n,0);enter(o,0);start=len(n[0].log)
        results.append(compare(label+'-unlink',n,o,RETURN))
        removed=association_state(n[0])
        assert val(n[0],MOUNT+head)==0 and val(n[0],MOUNT+head+8)==MOUNT+head
        assert val(n[0],VNODE+0x20)==val(n[0],VNODE+0x28)==0
        assert removed['vnode_hold']==before['vnode_hold'] and removed['mount_count']==before['mount_count']
        assert removed['preemption']==before['preemption']
        dump(label+'-unlinked-state',*n)
        (OUT/(label+'-unlink-effects.json')).write_text(json.dumps(n[0].log[start:],indent=2)+'\n')
        results[-1].update(before=before,inserted=inserted,removed=removed)
    report=dict(result='PASS',new_cases=len(results),checks=results,
        scope='insmntque function ABI; explicit empty mount queues and prior mount storage',
        old_checks_reexecuted=False,complete_mount_creation=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('result','new_cases','scope')}))


if __name__=='__main__':exercise()
