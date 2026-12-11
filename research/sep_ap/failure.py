"""Strict same-State SEP panic-buffer callees and independent C interface."""
import ctypes as C
import pipeline as p
import send as s
from failure_target import B, FAILURE, PANIC_STATE, SYNC, CREATE, BACKING, BUFFER

METHODS = (FAILURE, PANIC_STATE, SYNC, CREATE, BACKING, BUFFER)


class State(p.State):
    def call(self, pc, target, args, sp):
        if target not in METHODS:
            return super().call(pc, target, args, sp)
        result = readable(self, target, *(list(args[:3])+[0, 0, 0])[:3])
        if result['required'] is not None:
            raise s.NeedInput(**result['required'])
        if result['status'] != 1:
            raise s.NeedInput('code_continuation', pc=result['stop_pc'])
        return result['x0']


class Result(C.Structure):
    _fields_ = [('x0', s.U), ('stop_pc', s.U)]


def readable(state, entry, object_address, arg1=0, arg2=0):
    missing, exceptions = [], []
    def protect(fn, output=None):
        try:
            value = fn()
            if output is not None:
                output[0] = value
            return 1
        except s.NeedInput as exc:
            missing.append(exc.detail)
            return 0
        except BaseException as exc:
            exceptions.append(exc)
            return 0
    @s.READ
    def read(ctx, pc, a, n, output):
        return protect(lambda: state.load(a, n, pc), output)
    @s.WRITE
    def write(ctx, pc, a, n, v):
        return protect(lambda: state.store(a, n, v, pc))
    @s.AUTH
    def auth(ctx, pc, key, raw, modifier, output):
        return protect(lambda: state.authenticate('IA' if key else 'DA', raw, modifier, pc), output)
    @s.CALL
    def call(ctx, pc, target, count, args, output):
        return protect(lambda: state.call(pc, target, list(args[:count]), 0), output)
    env = s.Environment(None, read, write, auth, call)
    result = Result()
    method = C.CDLL(str(getattr(state, 'failure_library', state.q/'sep-panic-buffer/failure.so'))).sep_failure
    method.argtypes = [C.POINTER(s.Environment), s.U, s.U, s.U, s.U, C.POINTER(Result)]
    status = method(C.byref(env), entry, object_address, arg1, arg2, C.byref(result))
    if exceptions:
        raise exceptions[0]
    return dict(status=status, x0=result.x0, stop_pc=result.stop_pc,
        required=missing[0] if missing else None)


def restore(path, *, protocol, source, artifacts, q):
    """Recover this phase's own exact state, including its C dispatch library."""
    from pathlib import Path
    path = Path(path)
    phase = path.parent.parent.name
    if phase not in ('sep-panic-buffer', 'sep-panic-buffer-memory'):
        raise ValueError('own panic-buffer phase checkpoint required')
    saved, state, abi, frame = p.restore(path, protocol=protocol, source=source,
                                        artifacts=artifacts, q=q)
    state.__class__ = State
    state.failure_library = Path(q)/phase/'failure.so'
    return saved, state, abi, frame
