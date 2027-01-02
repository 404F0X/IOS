"""SPTM seed writer on PA-backed storage, stopping on absent loader DT bytes."""
import copy,json,sys,pathlib
from types import SimpleNamespace
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.mapped_return_check import restore,B,resume,state_json
from research.sptm_startup_memory.mapped_view_check import mapped_phase
from research.sptm_startup_memory.boot_caller_words import WORDS,FUNCTION_ENTRIES

CHECKPOINT=pathlib.Path('runs/sptm-mapped-return/20261210T102337.233365Z/continued.json')
ENTRY=B+0x73698
BOUNDARY=B+0x7253c


def prepare(artifact_root):
    p,a,saved=restore(SimpleNamespace(artifact_root=artifact_root,checkpoint=CHECKPOINT),expected_pc=B+0x6b7bc)
    caller=copy.deepcopy(p.state)
    a.code_words.update(WORDS)
    a.function_entries=tuple(sorted(set(a.function_entries)|set(FUNCTION_ENTRIES)))
    p.state['pc']=ENTRY
    return p,a,saved,caller


def check_loader(artifact_root,out,lib):
    import ctypes as C
    p,a,saved,caller=prepare(artifact_root)
    before=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    report,effects=mapped_phase(p,a,'pa-backed-real-seed-writer-missing-loader-dt',out)
    assert p.state['pc']==BOUNDARY and p.backing.integer(B+0xa50d0)==0
    assert p.backing.read(0,B+0xa5084,8)==b'randseed'
    assert p.backing.integer(B+0x589a0)==B+0x58228
    assert p.backing.integer(B+0x58228)==B+0x410000
    wanted=bytearray(before)
    backing,off,_,_=p.backing.resolve(0,B+0xa5084,8)
    assert backing is p.backing.data
    wanted[off:off+8]=b'randseed'
    assert bytes(wanted)==bytes(p.backing.data)
    # Independent readable C uses the same explicit regional view. The DT
    # pointer is consumed as a pointer, never translated by identity fallback.
    R=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64)
    W=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64)
    class API(C.Structure):_fields_=[('context',C.c_void_p),('read',R),('write',W)]
    model=bytearray(before);faults=[]
    @R
    def rd(ctx,address,dst,n):
        try:
            data,offset,space,pa=p.backing.resolve(BOUNDARY,address,n)
            source=model if space=='physical'else stack
            C.memmove(dst,bytes(source[offset:offset+n]),n);return 0
        except Exception:
            faults.append((address,n));return 1
    @W
    def wr(ctx,address,src,n):
        data,offset,space,pa=p.backing.resolve(0,address,n)
        assert space=='physical';model[offset:offset+n]=C.string_at(src,n);return 0
    api=API(None,rd,wr);stop=C.c_uint64();detail=C.c_uint64()
    lib.zone_random_loader.argtypes=[C.c_void_p,C.c_uint64,C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)]
    assert lib.zone_random_loader(C.byref(api),B,C.byref(stop),C.byref(detail))==1
    assert (stop.value,detail.value)==(BOUNDARY,B+0x410004)and faults==[(B+0x410004,4)]
    assert bytes(model)==bytes(p.backing.data)
    # Keep the complete accepted PA-view recipe and all suspended boot state.
    result=copy.deepcopy(saved);result['frame']=state_json(p.state)
    result['ram']=dict(saved['ram'],path='loader-seed-state.physical.bin')
    result['separate_storage'][0]['path']='loader-seed-state.stack.bin'
    result['scope']='component-ABI-experiment'
    result['seed_component_abi']=dict(entry=hex(ENTRY),caller='explicit73698ABI',
        retained_original_frame=state_json(caller),loader_storage_abi=None,
        unexecuted_upstream=['original enclosing73638 path before73698','real TTBR transition'],
        stop=dict(pc=hex(stop.value),address=hex(detail.value),reason=report['stop']['reason']))
    (out/'loader-seed-state.physical.bin').write_bytes(p.backing.data)
    (out/'loader-seed-state.stack.bin').write_bytes(p.backing.storages[0]['data'])
    (out/'loader-seed-state.json').write_text(json.dumps(result,indent=2)+'\n')
    report.update(independent_readable_c_full_pa_equal=True,seed_length=0,
        seed_prefix='randseed',seed_length_writer=hex(B+0x736d0),
        loader_boundary_address=hex(detail.value),checkpoint=str(out/'loader-seed-state.json'))
    return report
