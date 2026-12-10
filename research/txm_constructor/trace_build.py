"""Instrument only BL observation; guest operations and source words are intact."""
import argparse
import importlib.util
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_context'))
from build import build
from discover import B


def observe(source):
    line = next(line for line in source.splitlines() if line.lstrip().startswith('except (ValueError, KeyError, IndexError)'))
    indent = line[:len(line) - len(line.lstrip())] + '    '
    addition = ["if i.mnemonic == 'bl':",
                "    destination = i.operands[0].imm",
                "    encoding = int.from_bytes(i.bytes, 'little')",
                "    code = (f'event(s,100,{encoding}U,{destination}ULL,s->x[0],s->x[1],s->sp);' +",
                "            f'event(s,101,{encoding}U,{destination}ULL,s->x[2],s->x[3],s->x[4]);' +",
                "            f'event(s,102,{encoding}U,{destination}ULL,s->x[5],s->x[6],s->x[7]);' + code)"]
    return source.replace(line, '\n'.join(indent + text for text in addition) + '\n' + line, 1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.payload, args.artifact_root, args.output,
          spans=((B + 0x1b214, B + 0x1b4d0), (B + 0x21380, B + 0x215bc)),
          translation_extension=observe)
    # A helper engine must not also contain the uninstrumented caller: it
    # could otherwise execute the caller after a callee returns and bypass
    # the observation map until the next unknown PC.
    spec = importlib.util.spec_from_file_location('constructor_helper_spans', Path(__file__).with_name('build.py'))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    build(args.payload, args.artifact_root, args.output.parent / 'helper-map',
          spans=helper.SPANS[1:], translation_extension=helper.vector_operations)
