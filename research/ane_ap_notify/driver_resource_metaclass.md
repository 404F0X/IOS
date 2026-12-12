# 21G93 resource wrapper metaclass

Experiment before new execution: ACBA178 is the dynamic class object used by
8EA7A60. Identify its literal/static constructor and method fixups, execute the
real constructor to missing startup/typed inputs, then use an explicitly named
derived-constructor-tail ABI to produce its vptr by actual PACDA/STR and let
the real wrapper consume it on the same Bus. No allocator or OSMetaClass base
completion return is supplied. Native missing Frames remain separate targets.

Target identity: OSValueObject<H11ANESharedMemorySurfaceParms>, instance size18h.
8F0887C..8F088CC is the static constructor, referenced by format8 init pointer
7C26EA8. It resolves parent7C26DF0 -> OSObject metaclass ABA40E8, calls
857D86C OSMetaClass::OSMetaClass(name731CCF4,parent,size18), then signs
vtable7C27A90 at8F088BC and actually stores the dynamic vptr at8F088C0.
Static loader method slot7C27AF8 (+68) targets8F09054, diversity1601/keyIA/
address diversity. The class object is zero declaration storage, not a typed
heap view. Dynamic vptr bytes are never loaded from the image or test inputs.

Source baseline: fixed xnu-xnu-10063.141.1,
libkern/libkern/c++/OSValueObject.h:329..391 (MetaClass/alloc/new),
libkern/c++/OSMetaClass.cpp:574..638 and780..803 (base/preModLoad),
libkern/c++/OSObject.cpp:433, libkern/c++/OSValueObject.cpp:37.
Existing driver_collections/registry constructor patterns and strict Bus/PAC
primitives are reused as code; their RAM and initialization results are absent.

8F09054 really calls85C77B8 GetOSValueObjectKTV ->7AE50A0, then8581240 typed
operator new(size18). Its size comparison and allocator frontend execute on
the current Bus. The allocator is the actual shared typed_heap/iomalloc_type.c,
not a successful allocation service. The later OSObject constructor, derived
instance vptr and instanceConstructed code are C-bound but require real storage.

Two input distinctions remain explicit: an optional software-loader parent
pointer/method-slot fixup profile, and an optional finite compiler declaration
flags/size word. Neither supplies a zone/stats/percpu field. Interior8F088A8
tests have only8B class-vptr storage; the other32B base fields are absent. These
tests exercise actual derived-vptr production and dispatch while preserving the
full native startup and base-constructor dependencies.

Section evidence: ACBA178 is the member's S_ZEROFILL __DATA,__bss;
7C26EA8 is __DATA_CONST,__mod_init_func;7C26DF0 is __got;7C27AF8 is
__DATA_CONST,__const;731CCF4 is __TEXT,__cstring. The fresh40B declaration
ABI supplies BSS storage. It does not replace the subsequent real constructor
stores. Loader fixup resolution/signing is a separately recorded software ABI.

Result: Q/ane-driver-resource-metaclass/checks.json is
PASS_AP_RESOURCE_METACLASS_IDENTITY_WRITER_AND_WRAPPER. Six new inputs,
185 original instructions and independent C match all nonstack RAM, ordered
accesses, exact strict PCs/addresses and actual PAuth operations. Raw complete
Frames remain preserved separately; C has function-ABI scope. The old
eleven map/trace cases were not executed. Native target Frames and complete
input/output blocks are in *-target.json.gz; C outputs are saved before
comparison in C/*-C-target.json.gz.

The actual stop progression is:

| New input | Exact stop / missing input |
|---|---|
| Full static constructor, parent slot unknown |8F0889C /7C26DF0 (8B)|
| Explicit parent fixup resolved |857D8BC /7AE47C8 flags (4B)|
| Explicit compiler flags64 |802711C /7AE47A0 zone (8B)|
| Original preModLoad entry |857E6D0 /ABA1678 sStalledClassesLock (8B)|
| Actual derived writer then same-Bus wrapper |8581254 /7AE50CC KTV size (4B)|
| Same writer/dispatch with explicit compiler size18 |802711C /7AE50A0 zone (8B)|

The two writer/wrapper cases execute PACDA8F088BC→STR8F088C0, actual
wrapper AUTDA8EA7A84 and BLRAA8EA7A98→8F09054→85C77B8→8581240.
All other32B class fields remain unbacked in these tail-ABI cases. No base
constructor, logging or allocator success return is supplied. There is no
allocated instance and no completed native metaclass registration.

API: driver_resource_metaclass_reference handles the listed constructor/
allocation entries; driver_resource_metaclass_chain_reference wraps the real
factory/map implementation and routes its actual8F09054 invoke into this
allocator control flow. Both keep the existing Bus/PAuth/callee ABI. Compile
driver_resource_metaclass.c plus research/typed_heap/iomalloc_type.c; the
factory/map implementation is internally included and should not be linked
again. Public result layout is driver_resource_map_result. Calls model a
serialized function-ABI execution; private stacks are retained in raw targets.

Executed only new scopes, using existing WSL venv from R:

```text
python -B research/ane_ap_notify/driver_resource_metaclass.py
python -B research/ane_ap_notify/driver_resource_metaclass_check.py
```

Next real producer: typed ingestion/zone assignment and allocator inventory
for OSMetaClass::ExpansionData and GetOSValueObjectKTV, together with native
preModLoad lock/context initialization. AP865E3B8 kernel_task and the original
native resource Bus remain untouched.
