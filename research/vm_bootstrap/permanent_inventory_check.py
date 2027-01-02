"""Only new same-Bus permanent metadata/constructor/expansion paths."""
from permanent_inventory import *

def exercise():
    path=OUT/'checks.json';assert not path.exists(),'new target checks already saved'
    checks=[]
    n,data=metadata_entry();o,_=metadata_entry()
    checks.append(compare_root('real-zone-metadata-init-needs-produced-submap',n,o,B+0x8731d2c))
    metadata=save('metadata-needs-zone-submap',n,data)
    metadata_stop=dict(pc=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),checkpoint=str(metadata))
    del n,o;gc.collect()
    n,data=constructor();o,_=constructor();before=save('constructor-input',n,data)
    checks.append(compare_root('real-permanent-zone-constructor-call',n,o,B+0x8731b84))
    made=save('constructed-permanent-zone',n,data)
    report=dict(result='PASS',scope='NEW_RECONSTRUCTION',checks=checks,metadata_entry=metadata_stop,
        constructor_input=str(before),constructor_checkpoint=str(made),fields=fields(n[0]),
        new_original_instructions=sum(r['original_instructions']for r in checks),
        checkpoint=str(made),endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        old_checks_reexecuted=False,old_wakeup_returned=False,permanent_inventory_produced=False)
    path.write_text(json.dumps(report,indent=2)+'\n')
    if n[2].pc!=B+0x8731b84 or n[2].error:print(json.dumps(report,indent=2));return
    for b,a,f in(n,o):restore_frame(f,data['frame'])
    checks.append(compare_root('actual-permanent-allocation-needs-inventory-producer',n,o,RETURN))
    paused=save('permanent-allocation-needs-real-head',n,data)
    report.update(checkpoint=str(paused),endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        fields=fields(n[0]),new_original_instructions=sum(r['original_instructions']for r in checks))
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','metadata_entry','new_original_instructions','endpoint','error','detail','fields','checkpoint')},indent=2))

def expand():
    path=OUT/'checks.json';report=json.loads(path.read_text());assert not report.get('expansion_component_started')
    n,data=load('permanent-allocation-needs-real-head');o,_=load('permanent-allocation-needs-real-head')
    for b,a,f in(n,o):
        assert f.pc==B+0x80851b0 and val(b,ZONE+0x20)==0
        assert val(b,ZONE)==ZONE and val(b,ZONE+0x3c,4)&0x100
        # The actual caller has acquired this lock. This is an independent
        # explicit producer ABI, not a fabricated return or taken CBZ(head).
        ticket=val(b,ZONE+0x80,4);assert ticket>>24==(((ticket>>16)&255)+1)&255
        f.pc=B+0x808534c;f.sp=PRODUCER_STACK+0xff00;f.x[0]=ZONE;f.x[1]=0;f.x[30]=RETURN
    start=save('explicit-expander-input',n,data,expansion_abi='zone_expand_locked(zone1,0), caller-owned ticket; unknown partial head retained')
    row=compare_root('actual-permanent-expander-to-random-entry',n,o,B+0x81383c4);report['checks'].append(row)
    end=save('permanent-expander-random-entry',n,data,expansion_abi='explicit function-level expansion; not a branch from unknown partial head')
    report.update(expansion_component_started=True,expander_input=str(start),checkpoint=str(end),
        endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),fields=fields(n[0]),
        new_original_instructions=sum(r['original_instructions']for r in report['checks']))
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','endpoint','error','detail','fields','checkpoint')},indent=2))

def va():
    path=OUT/'checks.json';report=json.loads(path.read_text());assert not report.get('va_continued')
    n,data=load('permanent-expander-random-entry');o,_=load('permanent-expander-random-entry')
    row=compare_root('real-permanent-zone-va-to-next-resource',n,o,RETURN);report['checks'].append(row)
    end=save('permanent-expander-va-boundary',n,data,expansion_abi='explicit expansion component; old allocation remains at its unknown-head read')
    report.update(va_continued=True,checkpoint=str(end),endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        fields=fields(n[0]),new_original_instructions=sum(r['original_instructions']for r in report['checks']))
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','endpoint','error','detail','fields','checkpoint')},indent=2))

def crypto():
    path=OUT/'checks.json';report=json.loads(path.read_text());assert not report.get('crypto_loader_continued')
    n,data=load('permanent-expander-va-boundary');o,_=load('permanent-expander-va-boundary')
    assert n[2].pc==B+0x8137a20
    changes=crypto_loader(n);assert changes==crypto_loader(o)
    for b,a,f in(n,o):f.pc=B+0x8137a18
    start=save('permanent-expander-resolved-crypto-input',n,data,loader_relocations=changes,
        reload_protocol='actual8137a18/1c reload the decoded descriptor, not patched cached X25')
    row=compare_root('real-permanent-va-after-immutable-loader-relocations',n,o,RETURN);report['checks'].append(row)
    end=save('permanent-expander-real-vm-boundary',n,data,loader_relocations=changes,
        expansion_abi='explicit expansion; actual VA/page producers remain dependencies')
    report.update(crypto_loader_continued=True,loader_relocations=changes,crypto_input=str(start),checkpoint=str(end),
        endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),fields=fields(n[0]),
        new_original_instructions=sum(r['original_instructions']for r in report['checks']))
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','endpoint','error','detail','fields','checkpoint')},indent=2))

if __name__=='__main__':
    if os.environ.get('PERMANENT_INVENTORY_PHASE')=='crypto':crypto()
    elif os.environ.get('PERMANENT_INVENTORY_PHASE')=='va':va()
    elif os.environ.get('PERMANENT_INVENTORY_PHASE')=='expand':expand()
    else:exercise()
