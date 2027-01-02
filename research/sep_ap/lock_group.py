"""Readable prefixes for lock-group production on a strict supplied Bus."""
import ctypes as C
from pathlib import Path
import subprocess
import send as s
import mapping
from lock_group_target import B, INIT, GROUP_INIT


def restore(path,source,artifacts):
    from make_mapping import restore as restore_component
    return restore_component(path,source,artifacts,
        prefix='independent lock-group pre-initializer or raw-group method ABI;')


def build_readable(output):
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output),str(Path(__file__).with_suffix('.c'))],check=True)
    return output


def readable(state,entry,args,library):
    failure=[];exceptions=[]
    def protect(fn,out=None):
        try:
            value=fn()
            if out is not None:out[0]=value
            return 1
        except s.NeedInput as exc:failure.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:state.store(a,n,value,pc))
    @s.AUTH
    def auth(ctx,pc,key,raw,modifier,out):
        return protect(lambda:state.authenticate('IA' if key else 'DA',raw,modifier,pc),out)
    @s.CALL
    def call(ctx,pc,target,n,argv,out):
        def perform():raise s.NeedInput('service',pc=pc,target=target,args=list(argv[:n]))
        return protect(perform,out)
    env=s.Environment(None,read,write,auth,call);result=mapping.Result()
    lib=C.CDLL(str(library))
    if entry==INIT:name='sep_iolib_group_prefix';values=[]
    elif entry==GROUP_INIT:name='sep_group_init_prefix';values=args[:3]
    else:raise ValueError('unsupported explicit entry')
    method=getattr(lib,name)
    method.argtypes=[C.POINTER(s.Environment)]+[s.U]*len(values)+[C.POINTER(mapping.Result)]
    status=method(C.byref(env),*values,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=status,required=failure[0] if failure else None,
        x0=result.x0,stop_pc=result.stop_pc)
