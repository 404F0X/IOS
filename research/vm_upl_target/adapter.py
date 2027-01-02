"""Only the existing800-byte Frame/Bus/Arch ABI and this increment's target map."""
import ast
import ctypes as C
import functools
import json
import pathlib

U = C.c_uint64


@functools.lru_cache(maxsize=4)
def load_abi(artifact_root):
    root = pathlib.Path(artifact_root) / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    ns = dict(C=C, U=U, json=json, pathlib=pathlib)
    nodes = [n for n in ast.parse((root/'runtime.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name in ('Frame','Env')]
    nodes += [n for n in ast.parse((root/'engine.py').read_text()).body if isinstance(n,ast.ClassDef) and n.name=='Native']
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(root)+':existing-ABI','exec'),ns)
    return type('ABI',(),ns)


def run(bus,arch,frame,return_pc,*,artifact_root,run_root):
    abi=load_abi(str(pathlib.Path(artifact_root).resolve()))
    engine=abi.Native(bus,arch,frame,pathlib.Path(run_root)/'map.so')
    stop=engine.run(return_pc)
    return dict(stop=stop,returned=stop is None and frame.pc==return_pc,pc=hex(frame.pc),
                error=int(frame.error),detail=hex(frame.detail))
