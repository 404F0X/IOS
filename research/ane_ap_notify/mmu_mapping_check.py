"""Host-only restoration of the current mapper and both native fault epochs."""
from pathlib import Path
import json
import mmu_mapping as mapping


if __name__ == '__main__':
    output = Path('../../ane-mmu-mapping')
    payload = Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    artifacts = Path('../recovered-artifacts')
    rows = []
    for name, pc, error in ((None, 0x94D6C, 0), ('native_SCTLR', 0x94CB0, 3), ('native_table_AT', 0x967E8, 3)):
        saved, bus, arch, frame, engine = mapping.restore_checkpoint(payload, artifacts, output, name)
        expected = saved if name is None else saved['retained'][name]
        assert mapping.pool.frame_json(frame) == expected['frame']
        assert (frame.pc, frame.error, frame.detail) == (pc, error, int(expected['detail'], 16))
        assert engine.frame is frame and arch.daif == 0x80
        assert arch.table_projection is (name is None)
        if name is None:
            assert mapping.pool.value(bus, mapping.root.STATIC_ROOT) == 0xF8403
            assert mapping.pool.value(bus, mapping.ARENA) == 0xFC403
            assert mapping.pool.value(bus, mapping.root.ALLOCATOR + 16) == 2
            assert mapping.pool.value(bus, 0x50A548, 4) == 0
        else:
            assert arch.par is None
        if name == 'native_table_AT':
            assert frame.x[8] == 0xF8000
            assert mapping.pool.value(bus, mapping.root.STATIC_ROOT) == 0
            assert mapping.pool.value(bus, 0x50A548, 4) == 1
        rows.append(dict(epoch=name or 'current', pc=hex(pc), error=error,
                         restored_bytes=len(bus.bytes), guest_instructions=0))
    result = dict(status='PASS_HOST_ONLY_RESTORE', cases=rows)
    mapping.pool.write(output / 'restore.json', result)
    print(json.dumps(result))
