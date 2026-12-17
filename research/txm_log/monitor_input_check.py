"""Use the firmware-backed monitor inventory as the C source of TXM input."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import tempfile

import cold_check as cold
from cold_check import log, handoff, load, write, LoaderBacking
from boot_input_check import ROOT, provider, ConstructorPhase
from caller_records_check import caller_phase
import monitor_ap_input_check as joined
from monitor_image_catalog_check import firmware_image


def publication(ram):
    def capture(u,image,state,data,tree,*_):
        assert image+cold.PAGE==ram.images['TXM-ro'][1]
        assert state.log.dt==ram.tree and state.log.dt_length==ram.length
        assert state.log.bootargs==ram.boot_va+108
        assert state.config[0]==1
        for a,b in joined.FIELDS:
            assert bytes(state.config[a:b])==ram.shared[a:b]
        return dict(ready=True,fields=len(joined.COPIED))
    return capture


def main():
    cases=[('caller',handoff.ROOT,caller_phase),('constructor',ROOT,ConstructorPhase),
           ('exit',joined.ROOT/'exit',joined.exits)]
    outputs={}
    firmware={}
    with tempfile.TemporaryDirectory() as tmp:
        fn=cold.build(tmp,('boot_input.c',))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        for label,root,phase in cases:
            case=load(root/'input.json.gz')
            for name in ('SPTM','TXM'):
                path=Path(case['plan']['images'][name]['path'])
                if path not in firmware:
                    firmware[path]=firmware_image(path)
            raw,parsed=log.target(case['plan']['images']['TXM']['path'])
            actors={}
            for actor in ('target','C'):
                with closing(LoaderBacking(case['plan'])) as reader:
                    ram=phase(case,actor,reader)
                    report={}
                    calls=[]
                    row,_=cold.run(fn,case,ram,raw,parsed,entries=2049,
                                   tree_bytes=ram.serialized,used_pages=ram.used,
                                   input_provider=provider(lib,ram,report),shared=ram.shared,
                                   page_calls=calls,consumer=publication(ram))
                    assert row['stop']=='0x20894' and len(calls)==4
                    identity={}
                    for name,image in report.pop('images').items():
                        path=Path(case['plan']['images'][name]['path'])
                        expected,header=firmware[path]
                        assert all(image[k]==v for k,v in expected.items()),name
                        assert ram.read(image['header'],len(header))==header
                        identity[name]=dict(uuid=image['uuid'],version=image['source_version_text'],
                                            commands=image['commands'],header_bytes=len(header))
                    report.update(images=identity,known_tree_bytes=len(ram.serialized),
                                  cold_stop=row['stop'],cold_instructions=row['retired'],
                                  config_bytes=row['consumer']['fields'],external_requests=len(calls))
                    actors[actor]=report
                    print(label,actor,report['count'],report['selected'],report['used_pages'],
                          report['known_tree_bytes'],report['cold_instructions'],flush=True)
            assert actors['target']==actors['C']
            outputs[label]=actors['C']
    assert outputs['caller']['images']==outputs['constructor']['images']==outputs['exit']['images']
    out=handoff.LIVE/'monitor-input'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_MONITOR_INVENTORY_TO_TXM',sources=[str(root) for _,root,_ in cases],
                phases=outputs,direct_inventory=True,native_boot_admission=False,
                scope='C input adapter with explicit list, feature fields and arena placement. '
                      'Source and consumer are separate function ABIs. No external page service results.')
    write(out/'checks.json',report)
    print(report['status'],outputs['exit']['images'])


if __name__=='__main__':
    main()
