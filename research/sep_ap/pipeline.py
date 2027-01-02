"""Same-State readable-C component routing for native SEP transport calls."""
import ctypes as C
import gzip
import json
from pathlib import Path

import send as s
import asc_v6
import interrupt_lock as irq
import mailbox_receive
import transport
from community_session import SoftwareMailbox, NeedInput as PortNeedInput
from pipeline_target import B, POST, STATUS, TRACE

LAB_KEYS = dict(irq.LAB_KEYS, IA=(0x3c051e7a9264bfd8, 0x71f2b4680d9e53ac),
               DA=(0x5b1a76d20f843ec9, 0xe420b958ac136f07))


class Architecture(irq.Architecture):
    def operation(self, pc, word, pointer, modifier):
        if self.sites[pc][1] == 'pacda':
            assert self.sites[pc][0] == word
            return s.qarma.sign_canonical48(pointer, modifier, *self.keys['DA'], algorithm='qarma5', version='base')
        if self.sites[pc][1] == 'xpacd':
            assert self.sites[pc][0] == word
            return (pointer & 0xffffffffffff) | (0xffff000000000000 if pointer & (1 << 47) else 0)
        return super().operation(pc, word, pointer, modifier)


class State(irq.State):
    def __init__(self, protocol, *, mapped_base, q, registers=None, **kwargs):
        super().__init__(**kwargs)
        self.q = Path(q)
        self.peer = SoftwareMailbox(protocol, base=mapped_base)
        self.register_inputs = dict(registers or {})
        self.register_reads = []

    def load(self, address, width, pc):
        if self.peer.base <= address < self.peer.base + 0x88000:
            offset = address - self.peer.base
            if (pc, width) != (B + 0x884b4f4, 4) or offset not in self.register_inputs:
                raise s.NeedInput('MMIO_register_input', pc=pc, address=address, width=width)
            value = self.register_inputs[offset]
            self.register_reads.append(dict(pc=pc, address=address, width=width, value=value))
            self.trace.append(dict(op='load', pc=pc, address=address, width=width, value=value,
                                   source='explicit finite register input'))
            return value
        return super().load(address, width, pc)

    def store(self, address, width, value, pc):
        if self.peer.base <= address < self.peer.base + 0x88000:
            if pc != B + 0x884ac0c or width != 8:
                raise s.NeedInput('unbound_MMIO_write', pc=pc, address=address, width=width)
            try:
                self.peer.write(address, value, width=64)
            except PortNeedInput as exc:
                raise s.NeedInput(**exc.detail) from exc
            self.trace.append(dict(op='store', pc=pc, address=address, width=width, value=value,
                                   source='explicit software mailbox port contract'))
            return
        return super().store(address, width, value, pc)

    def authenticate(self, key, raw, modifier, pc):
        lo, hi = LAB_KEYS[key]
        result, matched = s.authenticate48(raw, modifier, lo, hi, algorithm='qarma5', version='base')
        if not matched:
            raise s.NeedInput('pointer_authentication_failure', key=key, raw=raw, modifier=modifier, pc=pc)
        self.trace.append(dict(op='authentication_input', key=key, raw=raw,
                               modifier=modifier, result=result, pc=pc,
                               source='explicit software LAB keys, actual target AUT'))
        return result

    def call(self, pc, target, args, sp):
        if target == POST:
            result = readable(self, args[0], args[2], args[4])
        elif target in (B + 0x884b3e4, B + 0x884b428):
            result = irq.readable(self, target, args[0], 0,
                                  self.q / 'sep-interrupt-lock/interrupt_lock.so')
        elif target == B + 0x884abf8:
            result = asc_v6.readable(self, target, args[0], args[1],
                                     self.q / 'sep-asc-v6/asc_v6.so')
        elif target == B + 0x884b4ec:
            result = mailbox_receive.readable(self, target, args, sp,
                library=self.q / 'sep-ap-mailbox-receive/mailbox_receive.so')
        elif target in (STATUS, TRACE):
            result = helper(self, target, args[0], args[1] if target == TRACE else 0)
        else:
            raise s.NeedInput('service', pc=pc, target=target, args=list(args),
                              role='unimplemented real transport callee')
        if result['required'] is not None:
            raise s.NeedInput(**result['required'])
        if result['status'] != 1:
            raise s.NeedInput('code_continuation', pc=result['stop_pc'])
        return result['x0']


class Result(C.Structure):
    _fields_ = [('x0', s.U), ('stop_pc', s.U)]


def helper(state, entry, object_address, argument):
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
    def read(ctx, pc, a, n, out):
        return protect(lambda: state.load(a, n, pc), out)
    @s.WRITE
    def write(ctx, pc, a, n, value):
        return protect(lambda: state.store(a, n, value, pc))
    @s.AUTH
    def auth(ctx, pc, key, raw, modifier, out):
        return protect(lambda: state.authenticate('IA' if key else 'DA', raw, modifier, pc), out)
    @s.CALL
    def call(ctx, pc, target, count, args, out):
        return protect(lambda: state.call(pc, target, list(args[:count]), 0), out)
    env = s.Environment(None, read, write, auth, call)
    result = Result()
    library = C.CDLL(str(state.q / 'sep-pipeline/pipeline.so'))
    method = getattr(library, 'sep_pipeline_status' if entry == STATUS else 'sep_pipeline_trace')
    method.argtypes = [C.POINTER(s.Environment), s.U, s.U, C.POINTER(Result)]
    status = method(C.byref(env), object_address, argument, C.byref(result))
    if exceptions:
        raise exceptions[0]
    return dict(status=status, x0=result.x0, stop_pc=result.stop_pc,
                required=missing[0] if missing else None)


def readable(state, object_address, packet_address, wait=0):
    return transport.readable(state, dict(entry=POST, object=object_address,
        message=packet_address, wait=wait), state.q / 'sep-ap-send/transport-21G93/transport.so')


def restore(path, *, protocol, source, artifacts, q):
    """Restore an own stopped call without satisfying its missing dependency."""
    with gzip.open(path, 'rt') as stream:
        saved = json.load(stream)
    if not saved.get('LAB', '').startswith(('single explicit ready-object ABI;',
                                           'single zero-filled raw-storage constructor ABI')):
        raise ValueError('own single-Bus transport checkpoint required')
    keys = {key: tuple(int(v, 16) for v in pair)
            for key, pair in saved['software_LAB_keys'].items()}
    if keys != LAB_KEYS:
        raise ValueError('different software PAC profile')
    peer = SoftwareMailbox.restore(protocol, saved['peer'])
    state = State(protocol, mapped_base=peer.base, q=q, source=source,
                  architecture=saved['architecture'],
                  registers={int(k): v for k, v in saved.get('register_inputs', {}).items()})
    for block in saved['memory']:
        address = int(block['address'], 16)
        for n, byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address + n in state.memory:
                raise ValueError('overlapping checkpoint RAM')
            state.memory[address + n] = byte
    state.trace, state.proofs = saved['trace'], saved['proofs']
    state.arch_events, state.peer = saved['arch_events'], peer
    state.register_reads = [{key: row[key] for key in ('pc', 'address', 'width', 'value')}
        for row in state.trace if row.get('source') == 'explicit finite register input']
    abi = s.load_abi(Path(artifacts))
    frame = abi.Frame()
    old = saved['frame']
    frame.x[:] = [int(v, 16) for v in old['x']]
    for name in ('sp', 'pc', 'nzcv', 'detail'):
        setattr(frame, name, int(old[name], 16))
    frame.error = old['error']
    C.memmove(C.addressof(frame.q), bytes.fromhex(old['q']), C.sizeof(frame.q))
    return saved, state, abi, frame
