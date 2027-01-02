# Current-reset named object and registry constructor

The new actual GPIO caller runs7C34-to7CA4 on the same reset Bus. Its wrapper
8874 passes `[allocated_object,B46CE,current_configuration,8]` to2205C.
This component implements2205C,323C4 and32E04; the wrapper and caller are
implemented by `mmu_runtime_gpio.c`.

The constructor allocates a real0x30 registry through940B4 and registers it
under the configuration's existing registry using a real0x10 method-heap
node from93AC8. BC60 reads/updates the actual first-use guard. Optional
registry lock/unlock hook pointers remain strict real-callee invocations.
The source name is copied byte-by-byte into the object's31-byte bounded
inline name, then terminated at the actual selected index. The current
508720 callback is selected before the real vtable slot+10 setter2CF5C.
The parent,2205C and8874 vptr writes occur in their original order.

`runtime_object_registry_allocate` exposes940B4/93AC8 and9F4A0, using the
existing boundary-tag allocator and current Bus heap/mutex/header data.
`runtime_object_registry_reference` exposes the three constructor entries.
Both require the explicit serialized single-PE CAS profile1. All ordinary
accesses carry original PCs, including the CAS read and conditional write.
Their result is a function ABI with X0 and nonstack effects, rather than a
complete native Frame. Neither API selects allocation addresses or backing.

The new cached target is
`Q/ane-mmu-runtime-gpio/actual-config-GPIO.json.gz`. Its initial7C34 Bus is
the only runtime input. Clock owns the single complete caller C comparison;
this component performs syntax preparation and is linked into that case.
No standalone constructor target is fabricated and no earlier C/guest case
is rerun.

The single combined C run passed at
`Q/ane-mmu-runtime-gpio/C/checks.json`:695 saved original words,89 ordered
nonstack reads,77 writes and6348464B complete nonstack RAM match. Architecture,
Device state and the existing counter ledger remain equal. All three real
method-heap allocations are computed from current boundary tags: the caller's
0x50 object, this constructor's0x30 registry and its0x10 parent-list node.
No allocation/callee return service or write replay is used.

The resulting GPIO is20006BA6F8, published by the actual2205C constructor
to5085D0 and by the caller to configuration+140 (D9778). Base vptrD4E80,
flags0x14 and the currently selected callback are produced before2205C's
D4850 publication;8874 then installs final vptrD41B0 and its+48 constant.
The registry inherits the actual configuration registry and updates that
parent's own head/count. The constructor's unknown hook/assertion branches
retain strict PC/target metadata. No separate checker is needed: the new
combined caller scope directly exercises both exported component APIs.

The subsequent environment component additionally calls
`runtime_object_registry_reference` at93CA8 with `[alignment,size]`. This
entry validates the real power-of-two/method-heap condition, takes50A418,
calculates alignment over-allocation, executes the existing boundary-tag
allocator, and writes the original-user/AB5C155A pair at aligned-10. The
9F6F4 fallback independently uses this Bus's runtime heap/guard/mutex and
the original aligned-allocation algorithm. No allocation value is supplied.
This new entry is included in the environment's new combined C scope; the
previous GPIO input remains cached.
