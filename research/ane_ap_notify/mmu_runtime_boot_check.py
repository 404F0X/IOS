"""Host-only restoration of the new banked-stack runtime epochs."""
import argparse
from pathlib import Path
import mmu_runtime_boot as runtime


def check(args):
    summary=runtime.pool.read(args.output/'checks.json')
    assert summary['status']=='PASS_STRICT_RUNTIME_BOUNDARY'
    assert summary['independent_C_banked_stack']
    rows=[]
    for stage in (None,'actual-runtime-entry-native-stack-boundary',
                  'actual-runtime-prologue-native-SP-EL1-boundary',
                  'actual-banked-SP-and-native-patchbay-boundary'):
        saved,bus,arch,f,_=runtime.restore_checkpoint(args.payload,args.artifact_root,args.output,stage)
        assert runtime.pool.frame_json(f)==saved['frame']
        assert (int(f.error),int(f.detail))==(saved['error'],int(saved['detail'],16))
        assert bus.bytes==runtime.boot.unpack(saved['ram_overlay']) and arch.state()==saved['architecture']
        assert arch.banked_sp and bus.arch is arch
        assert bus.mmio_input==saved['mmio_input'] and bus.mmio_writes==saved['mmio_writes']
        assert bus.code_base==int(summary.get('code_base','0'),16)
        assert bus.data_delta==int(summary.get('data_delta','0'),16)
        rows.append(dict(epoch=stage or 'current',status='PASS',pc=hex(f.pc),RAM_bytes=len(bus.bytes),
                         SPSel=arch.values['spsel'],SP_EL1=arch.values.get('sp_el1'),guest_instructions=0))
    result=dict(status='PASS',epochs=rows,guest_instructions=0)
    runtime.pool.write(args.output/'restore-check.json',result)
    print(result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--artifact-root',type=Path,default=Path('../recovered-artifacts'))
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-boot'))
    check(p.parse_args())
