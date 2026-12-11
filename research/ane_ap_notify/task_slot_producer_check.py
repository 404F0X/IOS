"""Build and run only the new producer-to-event chain."""
import argparse
import json
from pathlib import Path
from task_slot_producer import build, execute, check_saved_provenance


def check(payload, artifact_root, base_map, output):
    output.mkdir(parents=True, exist_ok=True)
    (output/'experiment.json').write_text(json.dumps(dict(
        hypothesis='native reserve and descriptor-copy writers produce the active/NID/observer/token state consumed by H16 event lookup',
        expected='qid2 starts empty, target reserves slots0 then1, native copies distinct descriptor NIDs, next reservation fails, event for second NID resolves slot1',
        rejection='any host slot-table seed, wrong copied descriptor, unintended device access or original-word mismatch rejects this chain'), indent=2)+'\n')
    build(payload, artifact_root, base_map, output)
    execute(payload, artifact_root, output)
    check_saved_provenance(output)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('payload', 'artifact-root', 'base-map', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    check(**vars(p.parse_args()))
