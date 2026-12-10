"""Check newly produced command/IRQ state from saved runs; never replay paths."""
import argparse
import json
from pathlib import Path


def check(command,returned,output):
    source=json.loads((command/'checkpoint.json').read_text())
    final=json.loads((returned/'checkpoint.json').read_text())
    trace=json.loads((command/'trace.json').read_text())
    def memory(saved):
        b={a:v for r in saved['ram'] for a,v in enumerate(bytes.fromhex(r['data']),int(r['address'],16))}
        return lambda a,n=8:int.from_bytes(bytes(b[a+k] for k in range(n)),'little')
    g,f=memory(source),memory(final)
    queue,ready,reply=(g(0x200000+k) for k in (0x68,0x70,0x78))
    inbound,outbound=g(0x200280),g(0x2002A0)
    assert g(queue+0x10,4)==g(queue+0x14,4)==2
    assert g(0x200098)==g(0x2000F8)==2 and g(0x3F1004,4)==2
    assert g(inbound+0x40)==0x250000 and g(inbound+0x48)==0x10C0
    assert g(outbound+0x40)==0x252000 and g(outbound+0x48)==0x20C0
    assert g(inbound+0x74,4)==0x68 and g(inbound+0x98)==0x50160098C
    assert g(outbound+0x98)==0x6E6F746966790000 and g(outbound+0xA0,4)==0x13579BDF
    assert g(0x20027C,1)==g(0x2002C0,4)==1
    assert g(reply)==0 and f(0x741000)==0
    assert g(0x790A0C,4)==g(0x790A8C,4)==0x100
    irq=g(0x5085D8)
    slot=g(irq+0x48)+(0x68>>5)*0x2B08+(0x68&31)*0x158
    used=g(slot+0x128)
    assert g(used+0x10)==0x26110 and g(used+0x20)==inbound
    node=g(0x780100)
    assert g(node)==0x10068
    value=g(node+8)
    assert g(value)==0x8A98 and g(g(value+8))==0x68
    replies=[(a[1],a[4]) for a in trace['accesses'] if a[0]=='w' and a[2]==reply]
    assert replies==[(0x9A99C,'0100000000000000'),(0x9AB40,'0000000000000000')]
    assert final['frame']['pc']=='0x407c8' and final['frame']['x'][0]=='0x0'
    report=dict(status='PASS',cases=1,queue_read_write=[2,2],history_command=2,
        inbound=hex(inbound),outbound=hex(outbound),endpoint_state=1,configured=1,
        irq_id='0x68',irq_token=hex(g(inbound+0x70,4)),irq_callback='0x26110',
        hal_callback='0x8a98',hal_key='0x10068',mask_disable_enable_words=['0x100','0x100'],
        reply_producer_consumer=['9a99c signal1','9ab40 CAS1->0'],
        scheduler='Queue notification preempts the runnable sender; worker replies and blocks; restored sender consumes its signalled reply wait.',
        command_call_returned=True,mutex_owner=0,next_pc='0x407c8',
        next_boundary='controller+178 companion object remains an upstream object input')
    output.mkdir(parents=True,exist_ok=True)
    (output/'state-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('command','returned','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
