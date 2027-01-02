"""Reusable target matching factory using the ANE AP LAB instruction/data keys.

No completed object or previous result is imported. State.memory can alias an
existing Bus's mutable byte dictionary, so constructors execute in that Bus.
"""
from __future__ import annotations
import argparse,ast,copy,json
from pathlib import Path
from types import SimpleNamespace
import matching_service as core
from community_packet import authenticate48
from community_irq_copy import DA as FOREIGN_DA,sign
from accessor import blend

SENDER=Path(__file__).resolve().parents[1]/'ane_sender'


def _profile_function(path,name,constants):
    """Execute only the exact tiny profile function, avoiding runtime imports.

    initializer_registry_pool imports its complete emulator pipeline. Extracting
    its unchanged public profile function avoids creating any pipeline state.
    """
    tree=ast.parse(path.read_text());namespace={};selected=None
    for node in tree.body:
        if isinstance(node,ast.Assign):
            for target in node.targets:
                if isinstance(target,ast.Name)and target.id in constants:
                    namespace[target.id]=ast.literal_eval(node.value)
        if isinstance(node,ast.FunctionDef)and node.name==name:selected=node
    assert selected is not None and set(constants)<=set(namespace)
    module=ast.Module(body=[selected],type_ignores=[])
    exec(compile(ast.fix_missing_locations(module),str(path),'exec'),namespace)
    return namespace[name](),dict(file=str(path),function=name,line=selected.lineno)


def unified_ap_profile():
    """Exact ap_pauth.lab_profile + initializer_registry_pool.lab_apda_profile."""
    instruction,ia_origin=_profile_function(SENDER/'ap_pauth.py','lab_profile',['SCOPE'])
    data,da_origin=_profile_function(SENDER/'initializer_registry_pool.py','lab_apda_profile',['APDA_SCOPE'])
    assert (instruction['algorithm'],instruction['version'],instruction['va_bits'])==('qarma5','base',48)
    assert instruction['enia']and instruction['enib']and data['enda']
    return dict(kind='LAB',label='AP-LAB-QARMA5-base-VA48-APIA-APIB-APDA-unified-v1',
        algorithm=instruction['algorithm'],version=instruction['version'],va_bits=instruction['va_bits'],
        keys=dict(APIA=copy.deepcopy(instruction['keys']['APIA']),APIB=copy.deepcopy(instruction['keys']['APIB']),
            APDA={k:data[k]for k in ('lo','hi','scope')}),
        instruction_controls={k:v for k,v in instruction.items()if k!='keys'},
        data_controls={k:v for k,v in data.items()if k not in ('lo','hi')},
        sources=[ia_origin,da_origin],software_LAB=True,hardware_binding=False)


def frame_from_ane(frame,*,fpcr=0,fpsr=0):
    """Convert the ANE compact hex Frame to this strict executor's raw Frame.

    ANE stores NZCV as a nibble and Q registers as 512 packed bytes. Missing
    FPCR/FPSR are explicit arguments (zero LAB defaults); no FP operation occurs.
    """
    number=lambda v:int(v,0)if isinstance(v,str)else int(v)
    packed=bytes.fromhex(frame['q']) if isinstance(frame['q'],str)else None
    return dict(x=[number(v)for v in frame['x']],q=[int.from_bytes(packed[j*16:j*16+16],'little')for j in range(32)]if packed is not None else list(frame['q']),
        pc=number(frame['pc']),sp=number(frame['sp']),nzcv=number(frame['nzcv'])<<28,
        fpcr=fpcr,fpsr=fpsr)


def frame_to_ane(frame):
    """Actual returned Frame in initializer_got_runtime.load_frame format."""
    return dict(x=[hex(v)for v in frame['x']],q=b''.join(v.to_bytes(16,'little')for v in frame['q']).hex(),
        pc=hex(frame['pc']),sp=hex(frame['sp']),nzcv=hex((frame['nzcv']>>28)&15),error=0,detail='0x0')


class MatchingFactory:
    """Target constructor/services/factory API over caller-owned memory."""
    def __init__(self,*,kernel,results_root,output,memory,caller_frame,
                 caller_stack_ranges=(),profile=None,memory_snapshot=None):
        self.profile=unified_ap_profile()if profile is None else copy.deepcopy(profile)
        assert self.profile==unified_ap_profile(),'explicit ANE AP unified LAB profile required'
        args=SimpleNamespace(kernel=Path(kernel),results_root=Path(results_root),output=Path(output))
        self.component=core.create_factory_component(args,memory=memory,caller_frame=caller_frame,
            pac_profile=self.profile,caller_stack_ranges=caller_stack_ranges,memory_snapshot=memory_snapshot)
        self.state=self.component['state'];self.memory=self.state.memory
        assert self.memory is memory
        self.frame=self.component['factory']['frame'];self.dictionary=self.frame['x'][0]
        self.services=self.component['services'];self.code=self.component['code']

    def get_object(self,key=core.KEYSYM):
        return self.component['drive']('api-get-object',self.component['fresh'](0x8587DCC,{0:self.dictionary,1:key}))

    def set_object(self,key,value):
        return self.component['drive']('api-set-object',self.component['fresh'](0x8588584,{0:self.dictionary,1:key,2:value}))

    def validate_new_consumers(self,*,memory_snapshot=None):
        return core.validate_component(self.component,memory_snapshot=memory_snapshot)

    def checkpoint(self,*,memory_snapshot=None):
        snapshot=self.state.snapshot_memory() if memory_snapshot is None else memory_snapshot(self.memory)
        return dict(frame=copy.deepcopy(self.frame),memory=snapshot,
            provenance='TARGET_CONSTRUCTED_MATCHING_DICTIONARY_UNIFIED_ANE_AP_LAB',
            profile=copy.deepcopy(self.profile),component_abi=copy.deepcopy(self.component['abi']))


def create_matching_dictionary(*,kernel,results_root,output,memory,caller_frame,caller_stack_ranges=(),memory_snapshot=None):
    """Return MatchingFactory with actual factory return Frame and same memory.

    The caller owns publication: resume engine.frame.pc (saved original X30)
    in its own caller executor. No receiver/vptr or driver fields are supplied.
    memory_snapshot(memory) changes serialization only; RAM remains aliased.
    """
    return MatchingFactory(kernel=kernel,results_root=results_root,output=output,
        memory=memory,caller_frame=caller_frame,caller_stack_ranges=caller_stack_ranges,
        memory_snapshot=memory_snapshot)


def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    assert(out/'experiment.json').exists()
    # Use only the accepted caller's architecture, no old Bus RAM or results.
    source=json.loads(args.config_stages.read_text())[0]['final_frame']
    incoming=frame_from_ane(source)
    core.write(out/'caller-frame-abi.json',dict(source=str(args.config_stages),field='stages[0].final_frame only',
        frame=incoming,fpcr_fpsr='explicit zero LAB arguments, absent from compact caller Frame',
        copied_prior_RAM=False,driver_receiver='preserved opaque argument register, body absent',
        caller_stack_write_range=[incoming['sp']-0x1000,incoming['sp']]))
    memory={}
    engine=create_matching_dictionary(kernel=args.kernel,results_root=args.results_root,output=out,
        memory=memory,caller_frame=incoming,caller_stack_ranges=[(incoming['sp']-0x1000,incoming['sp'])])
    assert engine.frame['pc']==incoming['x'][30]and engine.frame['sp']==incoming['sp']
    assert engine.frame['x'][19:30]==incoming['x'][19:30]
    result=engine.validate_new_consumers()
    # Audit actual target constructor stores and their new-profile signature.
    # No completed old object, object vptr patch or PAC re-sign service is read.
    checks=[];keys=engine.state.pac_keys
    for address,target,modifier,storepc in [
        (core.DICT,core.B+0x7A912D0,blend(core.DICT,0xCDA1),core.B+0x8589DB4),
        (core.KEYSYM,core.B+0x7A92AD0,blend(core.KEYSYM,0xCDA1),core.B+0x85BFED0),
        (core.VALUE,core.B+0x7A92AD0,blend(core.VALUE,0xCDA1),core.B+0x85BFED0)]:
        raw=core.number(engine.state,address,8)
        authenticated,ok=authenticate48(raw,modifier,*keys['DA'],algorithm='qarma5',version='base')
        assert ok and authenticated==target
        assert raw!=sign(target,modifier,FOREIGN_DA),'foreign-domain signature collision'
        stores=[]
        for case in engine.component['cases']:
            saved=json.loads((out/(case['name']+'.json')).read_text())
            stores.extend(e for e in saved['accesses']if e['op']=='store'and e['address']==address)
        assert len(stores)==1 and stores[0]['pc']==storepc and stores[0]['value']==raw,stores
        checks.append(dict(object=address,actual_constructor_store=storepc,raw_vptr=raw,
            authenticated_target=authenticated,APDA_matches=True,foreign_APDA_signature_differs=True,target_store_count=1))
    first=json.loads((out/'factory-to-missing-key-0.json').read_text())
    event=next(e for e in first['architecture_events']if e['op']=='pacibsp')
    assert event['value']==sign(incoming['x'][30],incoming['sp'],keys['IB'])
    core.write(out/'profile-construction-check.json',dict(status='PASS',profile=engine.profile,
        memory_identity_preserved=engine.memory is memory,old_object_RAM_imported=False,old_PAC_results_re_signed=False,
        constructor_vptr_checks=checks,initial_PACIBSP_matches_ANE_APIB=True,
        actual_caller_return=engine.frame['pc'],preserved_caller_sp=engine.frame['sp'],preserved_x19_through_x29=True))
    core.write(out/'factory-return-to-config.json',engine.checkpoint())
    core.write(out/'factory-return-frame-ane.json',frame_to_ane(engine.frame))
    result.update(status='PASS_UNIFIED_AP_FACTORY_AND_REAL_CONSUMERS',profile=engine.profile,
        actual_caller_return=engine.frame['pc'],same_memory_object=True,original_caller_preserved=True,
        target_constructor_PAC_production=True,old_objects_re_signed=False,old_cases_reexecuted=0,
        next='caller can execute driver+388 store with its own actual driver backing; native allocator/intern/meta remain strict')
    core.write(out/'results.json',result)
    print(json.dumps({k:v for k,v in result.items()if k!='components'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--results-root',type=Path,default=Path('../..'))
    p.add_argument('--config-stages',type=Path,default=Path('../../ane-config-finish/stages.json'))
    p.add_argument('--output',type=Path,default=Path('../../ane-matching-unified'))
    run(p.parse_args())
