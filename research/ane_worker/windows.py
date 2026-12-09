"""Complete target functions and their directly required allocation helpers."""
WINDOWS = (
    (0x23A94,0x23AC4), # actual manager factory-call and publication block
    (0x38268,0x38738), # complete priority adapter and wrapper constructor
    (0x9B224,0x9B624), # complete thread constructor; following bytes are switch data
    (0x9F6F4,0x9F7AC), # aligned allocator
    (0x9F300,0x9F438), # runtime heap acquisition / release
    (0x9F4A0,0x9F4E8), # normal runtime allocator
    (0xA4A50,0xA4A98), # actual per-thread accounting object allocation/init
    (0x93CA8,0x93DB8), # primary heap aligned allocation, fallback to runtime heap
    (0x96850,0x96874), # stack poison producer
    (0xA00CC,0xA00F4), # complete strcmp
    (0x5524,0x5674),   # complete bounded name-copy/zero-tail function
    (0x9A5D4,0x9A68C), # real pool index queue dequeue
    (0x9A83C,0x9A890), # queue occupancy
    (0x99ED4,0x99EF4), # stable queue-index snapshot
    (0x9A210,0x9A24C), # real free-block metadata producer
    (0x9A32C,0x9A3C4), # real split-block free-list reinsertion
    (0xA51A0,0xA51B8),(0xA514C,0xA5168),(0xA51E4,0xA51EC),
    (0xA5354,0xA5360),
    (0xA50A0,0xA50AC), # aligned allocation return thunk
    (0xA5028,0xA5038), # complete thread-attribute return thunk
    (0xA5764,0xA576C), # priority setter's base-priority producer
    (0xA57EC,0xA5810), # complete interrupt-accounting timestamp/trace helper
    (0xA52D0,0xA52EC), # real interrupt-mask accounting write helper
    (0x9B648,0x9B660), # registry lock/unlock veneers
    (0x9B958,0x9B964), # conditional runtime/registry mutex unlock
    (0x9B9E4,0x9BA40), # actual effective-priority producer
    (0xA559C,0xA55A4), # thread-attribute critical unlock veneer
    (0x9C018,0x9C040), # real allocated thread ID accessor
    (0x38820,0x38994), # optional worker trace registration
    (0x9BC20,0x9BEF0), # complete thread-attribute setter; following switch data
    (0x9BF28,0x9C018), # thread lookup and priority update
    (0x38994,0x389F4), # real worker-start event signal
    (0x9C254,0x9C26C), # real new-thread trampoline
    (0x38738,0x38820), # complete worker entry wrapper (next event service retained)
    (0x9C180,0x9C1A0), # current-thread ID accessor
    (0xA4490,0xA4714), # complete accounting query/lookup/snapshot + conversion wrapper
    (0x99B4C,0x99B70), # actual timer vtable+30 conversion method
    (0x23C84,0x23DEC), # complete manager worker callback, next manager lookup remains external
)
