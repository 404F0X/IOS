"""Same-state analysis wiring; reused dispatcher remains explicitly required."""
import importlib.util,pathlib
P=pathlib.Path(__file__).resolve().with_name('return_prefix.py')
spec=importlib.util.spec_from_file_location('r172_return',P);ret=importlib.util.module_from_spec(spec);spec.loader.exec_module(ret)
from save import save_61904,B
def enter_and_route(memory,arch,state,existing_r27_route,existing_event5_dispatch):
 result=save_61904(memory,arch,state)
 if result['status']!='DISPATCH_READY':return result
 # Must execute existing R27/R26 dispatcher+action with SAME objects/state,
 # preserving PAC failures/partial effects. No x0 result or PC reset supplied.
 existing_r27_route(memory,arch,state)
 if state['pc']!=B+0x6026c:return {'status':'ROUTE_STOP','pc':state['pc']}
 return ret.continue_6026c(memory,arch,state,existing_event5_dispatch)
