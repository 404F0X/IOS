"""One regression: reject both short and oversized SIMD state before memmove."""
import argparse
import ctypes
import json
from pathlib import Path
from unittest.mock import patch

import check


def regression(artifact_root, output):
    abi = check.handler_adapter.load_abi(artifact_root)
    expected = ctypes.sizeof(abi.Frame().q)
    results = []
    for size in (expected - 1, expected + 1):
        saved = dict(frame=dict(x=['0x0'] * 31, pc='0x947ec', sp='0xeba70',
                                nzcv='0x0', q=bytes(size).hex()))
        with patch.object(check.ctypes, 'memmove') as copy:
            try:
                check.load_frame(abi, saved)
            except ValueError as error:
                message = str(error)
            else:
                raise AssertionError(f'invalid SIMD length {size} accepted')
            copy.assert_not_called()
        results.append(dict(bytes=size, rejected=True, memmove_called=False,
                            diagnostic=message))
    report = dict(status='PASS', cases=1, expected_simd_bytes=expected,
                  lengths=results, reran_target_chain=False, reran_ready_case=False)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    regression(a.artifact_root, a.output)
