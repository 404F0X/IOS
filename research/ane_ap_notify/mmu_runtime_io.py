"""Route same-Bus Device mappings through an explicit peripheral interface.

Ports provide read(request)->bytes, write(request,data), state(). They must
raise KeyError without consuming state when an operation lacks an input.
No port or register value is inferred from physical RAM backing.
"""
from __future__ import annotations
import copy
from mmu_block import walk_s1e1,TranslationFault
from mmu_at import UnsupportedRegime


class Binding:
    def __init__(self,bus,port=None):
        self.bus,self.port=bus,port
        self.normal_read,self.normal_write=bus.read,bus.write

    def request(self,address,width,kind):
        bus=self.bus;domain=bus.arch.domain
        if domain is None or domain.entries or domain.accesses:
            raise KeyError('Device routing requires the declared synchronous uncached domain')
        try:walk=walk_s1e1(bus,bus.arch,address,kind)
        except (TranslationFault,UnsupportedRegime)as exc:raise KeyError(exc.args)from exc
        bank=bus.arch.values;inputs=bus.arch.inputs
        mair=bank.get('mair_el1',inputs.get('mair_el1'))
        attribute=(mair>>(8*((walk['descriptor']>>2)&7)))&255
        if attribute not in(0,4,8,12):
            end=walk['va_base']+walk['size']
            if address+width>end and self.request(end,address+width-end,kind)is not None:
                raise KeyError(('mixed Normal/Device beat',hex(address),width))
            return None
        if width not in(1,2,4,8)or address%width or address+width>walk['va_base']+walk['size']:
            raise KeyError(('unsupported Device alignment/beat',hex(address),width))
        return dict(pc=bus.pc,VA=address,PA=walk['pa'],width=width,
                    operation=kind,MAIR=attribute)

    def read(self,address,width):
        bus=self.bus
        # Preserve the established fetch path and its execute permissions.
        if address==bus.pc and width==4 and address in bus.code:
            return self.normal_read(address,width)
        bus.failed_beat=(address,width)
        try:request=self.request(address,width,'r')
        except KeyError:
            bus.accesses.append(('fault',bus.pc,address,width));raise
        if request is None:return self.normal_read(address,width)
        try:
            if self.port is None:raise KeyError(('missing Device port',request))
            data=self.port.read(request)
            if not isinstance(data,bytes)or len(data)!=width:
                raise KeyError(('invalid Device read response',request))
        except KeyError:
            bus.accesses.append(('fault',bus.pc,address,width));raise
        bus.walk_count+=1
        bus.accesses.append(('r',bus.pc,address,width,data.hex()))
        return data

    def write(self,address,data):
        bus=self.bus;bus.failed_beat=(address,len(data))
        request=self.request(address,len(data),'w')
        if request is None:return self.normal_write(address,data)
        if self.port is None:raise KeyError(('missing Device port',request))
        self.port.write(request,bytes(data))
        bus.walk_count+=1
        bus.mmio_writes.append(dict(pc=hex(bus.pc),address=hex(address),
            physical=hex(request['PA']),data=data.hex(),source='explicit Device port'))
        bus.accesses.append(('w',bus.pc,address,len(data),data.hex()))

    def state(self):
        return dict(version=1,port=None if self.port is None else copy.deepcopy(self.port.state()))


def install(bus,port=None):
    """Attach only to this live Bus; repeated installation changes its port."""
    if hasattr(bus,'device_io'):
        bus.device_io.port=port;return bus.device_io
    binding=Binding(bus,port);bus.device_io=binding
    bus.read,bus.write=binding.read,binding.write
    return binding


def restore(bus,saved,port_factory=None):
    if saved.get('version')!=1:raise KeyError('unsupported Device-port state')
    state=saved['port']
    if state is not None and port_factory is None:raise KeyError('explicit Device-port factory required')
    return install(bus,None if state is None else port_factory(copy.deepcopy(state)))


def restore_checkpoint(payload,artifact_root,directory,stage=None,port_factory=None):
    import mmu_runtime_configuration as prior
    return prior.restore_checkpoint(payload,artifact_root,directory,stage,port_factory)


def snapshot(bus,arch,frame,**extra):
    import mmu_runtime_configuration as prior
    return prior.snapshot(bus,arch,frame,**extra)
