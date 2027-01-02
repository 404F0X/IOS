"""Actual XNU shared-frame-metadata consumer entry points.

These APIs resume the supplied Frame/Bus. The caller owns its actual
SPTMArgs source object, mapping, physical domain and architectural state.
No source object, ready byte, allocation result or query result is supplied.
"""
from pathlib import Path
import importlib.util

_spec=importlib.util.spec_from_file_location('shared_metadata_target_abi',
 Path(__file__).resolve().parents[1]/'vm_upl_target/adapter.py')
_adapter=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_adapter)
B=0xfffffe0000000000

def initialize(bus,arch,frame,*,artifact_root,run_root):
 """Resume arm_init's actual +d0/BL pair using its retained X20."""
 if frame.pc!=B+0x814f824:raise ValueError('requires real814f824 caller prestate')
 return _adapter.run(bus,arch,frame,B+0x814f82c,
  artifact_root=artifact_root,run_root=run_root)

def query(bus,arch,frame,*,artifact_root,run_root):
 """Execute a caller's actual sptm_check_inflight request and return PC."""
 if frame.pc!=B+0x8726ff8:raise ValueError('requires real8726ff8 request prestate')
 return _adapter.run(bus,arch,frame,int(frame.x[30]),
  artifact_root=artifact_root,run_root=run_root)
