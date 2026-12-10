"""Reuse accepted target map; compile only the new readable continuation."""
import pathlib,sys,subprocess,json,shutil
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import P,OUT
source=pathlib.Path('runs/apfs-container')
for name in ('map.so','source-receipt.json'):
 shutil.copyfile(source/name,OUT/name)
r=subprocess.run(['cc','-shared','-fPIC','-O1','-o',str(OUT/'context.so'),str(pathlib.Path(__file__).with_name('context_readable.c'))],capture_output=True,text=True,timeout=30)
report=dict(target_map_reused=str(source/'map.so'),new_target_addresses=0,readable_compile=r.returncode,stderr=r.stderr)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report));assert r.returncode==0
