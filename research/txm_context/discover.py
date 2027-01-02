"""Locate the actual TXM parser wrapper and its embedded constructor inputs."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT = Path(__file__).resolve().parent
B = 0xfffffff017000000
ENTRY, END = B + 0x260ac, B + 0x26194


def target(payload):
    path = ROOT.parent / 'ane/ane_inspect.py'
    spec = importlib.util.spec_from_file_location('txm_macho_parser', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = Path(payload).read_bytes()
    parsed = module.macho(raw)
    if parsed is None or parsed['uuid'] != ['fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34']:
        raise ValueError('different TXM target')
    return raw, parsed


def read_va(raw, parsed, address, width):
    for segment in parsed['segments']:
        start = int(segment['vmaddr'], 16)
        if start <= address and address + width <= start + segment['filesize']:
            offset = segment['fileoff'] + address - start
            return raw[offset:offset + width]
    raise KeyError(('not file-backed', address, width))


def discover(payload, output):
    raw, parsed = target(payload)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    words = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
             for i in cs.disasm(read_va(raw, parsed, ENTRY, END - ENTRY), ENTRY)]
    assert len(words) * 4 == END - ENTRY
    callers = []
    for segment in parsed['segments']:
        if not segment['initprot'] & 4:
            continue
        start = int(segment['vmaddr'], 16)
        data = read_va(raw, parsed, start, segment['filesize'])
        for offset in range(0, len(data) - 3, 4):
            word = struct.unpack_from('<I', data, offset)[0]
            if word & 0xfc000000 != 0x94000000:
                continue
            delta = word & 0x3ffffff
            if delta & 0x2000000:
                delta -= 0x4000000
            destination = start + offset + delta * 4
            if destination in (ENTRY, B + 0x50c70, B + 0x50f2c):
                callers.append(dict(pc=hex(start + offset), target=hex(destination)))
    result = dict(uuid=parsed['uuid'], entry=hex(ENTRY), end=hex(END), words=words,
                  callers=callers, embedded_der=dict(begin=hex(B + 0xc6c4), end=hex(B + 0xc7ef),
                  bytes=read_va(raw, parsed, B + 0xc6c4, 0x12b).hex()),
                  constructor_input_window=[[hex(i.address), i.mnemonic, i.op_str] for i in cs.disasm(read_va(raw, parsed, B + 0x1b3ac, 0x2c), B + 0x1b3ac)])
    output.mkdir(parents=True, exist_ok=True)
    (output / 'discovery.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(instructions=len(words), callers=callers)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    discover(args.payload, args.output)
