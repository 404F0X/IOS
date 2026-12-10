"""Build only the 46 target words of the explicit provider components."""
import argparse
import json
from pathlib import Path
from program_variant_build import build as variant_build

B = 0xFFFFFE0000000000
WINDOWS = [(B+0x857DA14, B+0x857DA7C), (B+0x88B08AC, B+0x88B08BC),
           (B+0x88B0938, B+0x88B0954), (B+0x8EB3144, B+0x8EB3168)]


def build(payload, artifact_root, base_directory, source, output):
    data = json.loads(source.read_text())
    words = {int(w[0], 16): w for f in data['functions'] for w in f['words']}
    selected = [words[a] for start, end in WINDOWS for a in range(start, end, 4)]
    assert len(selected) == 46
    output.mkdir(parents=True, exist_ok=True)
    discovery = output / 'discovery.json'
    discovery.write_text(json.dumps(dict(words=selected), indent=2)+'\n')
    variant_build(payload, artifact_root, base_directory, discovery, output, windows=WINDOWS)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('payload', 'artifact-root', 'base-directory', 'source', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    build(**vars(p.parse_args()))
