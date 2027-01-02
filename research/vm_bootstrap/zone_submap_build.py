"""Reuse the accepted cumulative engine; compile only new C comparison glue."""
import argparse,json,pathlib,shutil,subprocess

p=argparse.ArgumentParser();p.add_argument('--artifact-root',required=True,type=pathlib.Path)
p.add_argument('--run-root',required=True,type=pathlib.Path);a=p.parse_args()
out=a.run_root.resolve();out.mkdir(parents=True,exist_ok=True)
base=a.artifact_root.resolve()/'runs/vfs-permanent-inventory'
for name in ('map.so','source-receipt.json'):
    target=out/name
    if not target.exists():shutil.copyfile(base/name,target)
here=pathlib.Path(__file__).resolve().parent
subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
    '-o',str(out/'zone_submap_readable.so'),str(here/'zone_submap_readable.c'),
    str(here/'bootstrap_readable.c')],check=True)
(out/'build-result.json').write_text(json.dumps(dict(result='PASS',
    base=str(base),target='21G93',
    binding='accepted build-21G93-rebind/data; code and format8 semantics identical',
    old_checks_reexecuted=False),indent=2)+'\n')
