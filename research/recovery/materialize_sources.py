"""Place the Git-backed legacy sources in an explicit external artifact root.

Existing differing files are preserved and reported as an error. Firmware,
runtime snapshots and generated native libraries are separate inputs.
"""
import argparse
import os
from pathlib import Path


def materialize(artifact_root, repository=None):
    repository = Path(repository) if repository else Path(__file__).resolve().parents[2]
    artifact_root = Path(artifact_root).resolve()
    source_suffixes = {'.py', '.c', '.h', '.inc', '.json', '.md', '.txt', '.asm', '.s'}
    aux_name = Path('reconstruction/monitors/sptm-owner-aux-r183/aux.py')
    aux_transport = aux_name.with_name('aux_source.py')
    sources = sorted(p for p in (repository / 'reconstruction').rglob('*')
                     if p.is_file() and p.suffix.lower() in source_suffixes
                     and 'txm-foundation-recovery' not in p.parts
                     and p.relative_to(repository) != aux_name)
    lift = repository / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    if lift.is_file():
        sources.append(lift)
    if not sources:
        raise FileNotFoundError('Git-backed legacy sources are absent')
    copied = 0
    for source in sources:
        relative = source.relative_to(repository)
        target = artifact_root / relative
        if relative == aux_transport:
            target = artifact_root / aux_name
            if not target.parent.resolve().is_relative_to(artifact_root):
                raise ValueError('legacy AUX parent escapes artifact root')
            # Preserve the original filename on NTFS without DOS-device parsing.
            if os.name == 'nt':
                target = Path('\\\\?\\' + str(target))
        elif not target.resolve().is_relative_to(artifact_root):
            raise ValueError(f'output path escapes artifact root: {relative}')
        data = source.read_bytes()
        if target.exists():
            if not target.is_file() or target.read_bytes() != data:
                raise FileExistsError(f'existing source differs; preserving {target}')
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(data)
        copied += 1
    return {'source_files': len(sources), 'new_files': copied, 'artifact_root': str(artifact_root)}


if __name__ == '__main__':
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(materialize(args.artifact_root)))
