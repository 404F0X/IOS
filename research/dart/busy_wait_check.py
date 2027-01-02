"""Host-only restore checks for finite counter consumption and WFE state."""
import argparse
from pathlib import Path
from busy_wait import BusyMethods,read,save,ram


def check(args):
    rows=[]
    for name in ('checkpoint','actual-deadline-before-unknown-WFE','WFE-event-before-next-counter'):
        saved=read(args.output/(name+'.json.gz'))
        state=saved['state'];m=BusyMethods.restore(args.kernel,state)
        restored=m.snapshot()
        assert m.frame()==state['frame'] and ram(restored)==ram(state)
        assert m.pending==state['pending']
        assert restored['busy_wait_service']==state['busy_wait_service']
        assert restored['diagnostic_lock_service']==state['diagnostic_lock_service']
        assert 'cntvctss_el0' not in m.arch,'consumed samples must not become a persistent register value'
        rows.append(dict(epoch=name,status='PASS',RAM_bytes=len(m.memory),guest_instructions=0,
                         cursor=m.counter_cursor,event_register=m.event_register))
    result=dict(status='PASS',epochs=rows,guest_instructions=0)
    save(args.output/'restore-check.json',result);print(result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    check(parser.parse_args())
