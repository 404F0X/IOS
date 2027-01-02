"""Original-word oracle for only the new block and recovered-context publisher.

Fragments stop on the actual BL destination; callee behavior is covered by the
accepted resource implementation and the new continuation, not replaced here.
"""
import argparse
import json
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import check as worker
from machine import WorkerState


def check(payload, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    abi = worker.handler_adapter.load_abi(artifact_root)
    regs = list(range(UC_ARM64_REG_X0, UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29, UC_ARM64_REG_X30]
    rows = []
    for start, end in ((0x9B29C, 0x9B2A0), (0x14508, 0x14518),
                       (0x14518, 0x34A70), (0x1451C, 0x14524)):
        bus = worker.WorkerMemory(raw)
        bus.put(0x200000, bytes([0xAA])*0x5000)
        bus.put(0x310000, bytes([0xAA])*0xB0)
        bus.put(0x508758, (0x740000).to_bytes(8, 'little'))
        f = abi.Frame()
        f.x[:] = [0x100+n for n in range(31)]
        f.pc, f.sp = start, 0x750000
        f.x[0], f.x[8], f.x[19], f.x[21] = 0x741000, 0x508000, 0x200000, 0
        if start == 0x9B29C:
            f.x[0], f.x[19] = 0x360000, 0x310000
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for page in sorted({start&~0xFFF, end&~0xFFF, 0x508000, 0x310000} | set(range(0x200000, 0x205000, 0x1000))):
            uc.mem_map(page, 0x1000)
        uc.mem_write(start, raw[start+0x4000:start+0x4040])
        for a, value in bus.bytes.items():
            uc.mem_write(a, bytes([value]))
        for reg, value in zip(regs, f.x):
            uc.reg_write(reg, int(value))
        uc.reg_write(UC_ARM64_REG_SP, f.sp)
        uc.emu_start(start, end, count=16)
        worker.handler_adapter.run(bus, WorkerState(0,0,0,0,0,0,0), f,
            artifact_root=artifact_root, map_directory=map_directory, boundary=end)
        assert f.error == 0 and f.pc == uc.reg_read(UC_ARM64_REG_PC) == end
        assert list(f.x) == [uc.reg_read(reg) for reg in regs]
        assert f.sp == uc.reg_read(UC_ARM64_REG_SP)
        for address, width in ((0x200000,0x5000), (0x310000,0xB0)):
            assert bytes(bus.bytes[address+k] for k in range(width)) == bytes(uc.mem_read(address,width))
        count = 1 if start == 0x14518 else (end-start)//4
        rows.append(dict(start=hex(start), end=hex(end), original_words=raw[start+0x4000:start+0x4000+count*4].hex()))
    report = dict(status='PASS', cases=1, fragments=rows, oracle='Unicorn executes exact original words; all GPR/SP/PC and touched object bytes compared')
    output.mkdir(parents=True, exist_ok=True)
    (output/'word-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS', cases=1, fragments=len(rows))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'artifact-root', 'map-directory', 'output'):
        p.add_argument('--'+name, required=True, type=Path)
    check(**vars(p.parse_args()))
