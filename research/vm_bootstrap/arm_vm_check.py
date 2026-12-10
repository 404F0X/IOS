"""Read-only source admission: no target or old diagnostic is rerun."""
from arm_vm_model import OUT,current_boundary
import json

if __name__=='__main__':
    boundary=current_boundary()
    (OUT/'boot-input-boundary.json').write_text(json.dumps(boundary,indent=2)+'\n')
    print(json.dumps(boundary,indent=2))
