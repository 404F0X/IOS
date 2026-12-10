"""Target ASCWrapV6 leaf execution on the original-community FIFO contract.

Object, packet storage and mapped VA are explicit software leaf ABI inputs.
The peer models ports; it supplies no physical address, provider or SEP body.
"""
from pathlib import Path

import send
from community_session import SoftwareMailbox, NeedInput

B = 0xfffffe0000000000
WRITE_PAIR = B + 0x884abf8
READ_PAIR = B + 0x884abdc
READ32 = B + 0x884b4ec


class PortState(send.State):
    def __init__(self, peer, **kwargs):
        super().__init__(**kwargs)
        self.peer = peer

    def _port(self, address, width):
        return self.peer.base <= address < self.peer.base + 0x88000

    def _read_port(self, address, bits):
        try:
            return self.peer.read(address, width=bits)
        except NeedInput as exc:
            raise send.NeedInput(**exc.detail) from exc

    def _write_port(self, address, value, bits):
        try:
            self.peer.write(address, value, width=bits)
        except NeedInput as exc:
            raise send.NeedInput(**exc.detail) from exc

    def load(self, address, width, pc):
        if not self._port(address, width):
            return super().load(address, width, pc)
        if pc not in (B + 0x884abec, B + 0x884b4f4):
            raise send.NeedInput('unbound_target_port_read', pc=pc, address=address, width=width)
        if width == 16:
            value = self._read_port(address, 64)
            value |= self._read_port(address + 8, 64) << 64
        else:
            value = self._read_port(address, width * 8)
        self.trace.append(dict(op='load', pc=pc, address=address, width=width,
                               value=value, source='explicit software ASC FIFO contract'))
        return value

    def store(self, address, width, value, pc):
        if not self._port(address, width):
            return super().store(address, width, value, pc)
        if pc != B + 0x884ac0c:
            raise send.NeedInput('unbound_target_port_write', pc=pc, address=address, width=width)
        if width == 16:
            self._write_port(address, value & ((1 << 64) - 1), 64)
            self._write_port(address + 8, value >> 64, 64)
        else:
            self._write_port(address, value, width * 8)
        self.trace.append(dict(op='store', pc=pc, address=address, width=width,
                               value=value, source='explicit software ASC FIFO contract'))


class TargetMailboxLeaves:
    """Execute existing target-word maps; preserve one Bus between leaf calls."""
    def __init__(self, protocol, *, artifacts, q, mapped_base, object_address,
                 packet_address, stack_pointer, return_address):
        self.abi = send.load_abi(Path(artifacts))
        self.peer = SoftwareMailbox(protocol, base=mapped_base)
        self.state = PortState(self.peer)
        self.object = object_address
        self.packet = packet_address
        self.sp = stack_pointer
        self.return_address = return_address
        self.maps = {
            WRITE_PAIR: Path(q) / 'sep-asc-v6/map/map.so',
            READ_PAIR: Path(q) / 'sep-ap-mailbox-receive/map/map.so',
            READ32: Path(q) / 'sep-ap-mailbox-receive/map/map.so',
        }
        for name in self.maps.values():
            if not name.is_file():
                raise NeedInput('compiled_target_leaf_map', path=str(name))
        self.calls = []
        self._put(self.object + 0x100, 8, mapped_base)
        self._put(self.packet, 16, 0)

    def _put(self, address, width, value):
        for n, byte in enumerate(value.to_bytes(width, 'little')):
            self.state.memory[address + n] = byte

    def _run(self, entry, arg1):
        frame = self.abi.Frame()
        frame.x[0], frame.x[1], frame.x[30] = self.object, arg1, self.return_address
        frame.sp, frame.pc = self.sp, entry
        bus = send.Bus(self.state)
        architecture = send.Architecture(self.state, {}, {})
        machine = self.abi.Native(bus, architecture, frame, self.maps[entry])
        machine.run(self.return_address)
        self.calls.append(dict(entry=entry, frame=send.snapshot(frame)))
        if frame.error or frame.pc != self.return_address:
            raise NeedInput('target_leaf_stopped', entry=entry, frame=send.snapshot(frame),
                            required=bus.required)
        return int(frame.x[0])

    def send_pair(self, word0, word1=0):
        # _put is the caller's explicit packet ABI setup, outside guest execution.
        self._put(self.packet, 8, word0)
        self._put(self.packet + 8, 8, word1)
        self._run(WRITE_PAIR, self.packet)

    def read_control(self):
        return self._run(READ32, 0x8114)

    def receive_pair(self):
        self._run(READ_PAIR, self.packet)
        return tuple(int.from_bytes(bytes(self.state.memory[self.packet + n + k]
                     for k in range(8)), 'little') for n in (0, 8))
