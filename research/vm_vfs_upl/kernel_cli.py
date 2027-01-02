import json,pathlib,sys
from producer import KernelStateAdapter
import replay
c=json.loads(pathlib.Path(sys.argv[1]).read_text());a=KernelStateAdapter(c['state']);a.scenario=c['scenario'];out=replay.run(c['scenario'],adapter=a);out['device_hex']=a.device.hex();out['physical_bytes']=a.physical;out['vm_state']=a.state
print(json.dumps(out,indent=2))
