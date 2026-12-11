"""Restore new bootstrap epochs without running a guest instruction."""
import argparse
from pathlib import Path
import mmu_bootstrap as boot


def check(args):
    summary=boot.pool.read(args.output/'checks.json')
    assert summary['status']=='PASS'
    rows=[]
    for case in summary['cases']:
        directory=args.output/('code-'+case['code_execution_base'][2:]+'-data-'+case['data_delta'][2:]+'-PARange-'+str(case['PARange']))
        for stage in (None,'native-input-0','native-input-2','native-input-3'):
            saved,bus,arch,frame,engine=boot.restore_checkpoint(args.payload,args.artifact_root,directory,stage)
            assert boot.pool.frame_json(frame)==saved['frame']
            assert int(frame.error)==saved['error'] and int(frame.detail)==int(saved['detail'],16)
            assert bus.bytes==boot.unpack(saved['ram_overlay'])
            assert arch.state()==saved['architecture']
            assert bus.mmio_input==saved['mmio_input'] and bus.mmio_writes==saved['mmio_writes']
            # Binding comparison is a read of the saved input, not guest replay.
            raw=args.payload.read_bytes()
            image=boot.pool.macho(raw)
            for pc,word in bus.code.items():
                assert word==boot.pool.read_va(raw,image['segments'],pc-bus.code_base,4)
            rows.append(dict(case=directory.name,epoch=stage or 'current',pc=hex(frame.pc),
                             ram_bytes=len(bus.bytes),guest_instructions=0,status='PASS'))
    result=dict(status='PASS',epochs=len(rows),guest_instructions=0,checks=rows)
    boot.pool.write(args.output/'restore-check.json',result)
    print(result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-bootstrap'))
    check(p.parse_args())
