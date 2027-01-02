# Native base/allocator pool lifecycle

Hypothesis before execution: the new cold_heap_context Bus can execute the first
real323c4/32e04/BC60 object-registry initialization before actual33098 callback
registration. The native940b4/93ac8 allocators then supply complete1024-mutex and
2028-semaphore inventories without allocation-return or base-return services.

Only this new parent's checkpoint is accepted. The old resource and receiver
RAM are never inputs. Explicit inherited boot contracts remain software region,
guard, thread bootstrap and DAIF. Native missing reads produce strict saved
Frames before any new cold S_ZEROFILL admission.

Actual4278 provides the configuration factory arguments. It allocates0x2a8 via
8734/940b4 and calls7b84/1cb34. We pause the constructor at1cbc8 after its full
323c4 base lifecycle and real+d8/+e0 count production. This pending full native
constructor Frame remains separate while the lazy pool methods consume those
already-produced fields. Actual1df00 loads1024; actual1dc9c loads2028. Callback
registration occurs after the first base registry initialization.

`--prepare-only` binds original code and compiles independent C models without
restoring RAM or executing guests. `restore_checkpoint` will expose the new
pool continuation as saved,bus,arch,frame,engine. Final target/oracle artifacts
and each strict boundary are written under Q/ane-resource-pool-native.

## Completed same-Bus result

`checks.json`: **PASS_NATIVE_POOL_LIFECYCLE, 1,943,161 original instructions**.
All new ordinary words execute in Unicorn; full GPR/SIMD/SP/PC/NZCV, own RAM and
ordered write bytes match. Independent C models check both entire rings, all
resource allocation block sizes and resource/free conservation. No allocation,
base-constructor, queue or mutex success-return service is present.

The real caller allocates config **7817fd18**, including its complete native
base. **BC78 →32e50 →33098** is the observed order, each once: guard1 is produced
before registry initialization and later callback registration. All three base
calls execute323c4. The absent508720 callback override is a separately declared
cold S_ZEROFILL0 input; real3270c chooses32734. The actual file-backed base
vtable slotd4e90→2cf5c and config initializerd9ce8 are admitted from target bytes
after saving their missing-read Frames.

Mutex pool **7817fc28** contains1024 target-initialized resources; semaphore pool
**78177b38** contains2028. There are3056 actual93ac8 entries, including every
resource. Native940b4 supplies config/pool/queue/registry objects. Ring buffers
are actual runtime allocations at7807dbd0 and78079470. After full lazy caller,
callback registration and class consumer, mutex reader/writer=1029/2048 leaves
**1019 free**, semaphore2030/4056 leaves **2026 free**. Callback context7817fb58
and all resource mutexes are released.

Actual85700→84df0 returns0 at **8570c** after constructing class0, stride16,
count25, two actual region handles0/1, and416 cleared backing bytes at78167b80.
This return precedes the enclosing outer-receiver use.

The pending complete config constructor remains at **1cbc8**. Its native Frame
is `saved['check']['configuration_native_prefix_frame']`; its original live
64KiB stack at7d200000 is retained unchanged in the final Bus. Subsequent method
calls use7d240000, and the suspended class caller's separate region initializer
uses7d220000. `pending-full-config-constructor.json.gz` also retains the original
full prefix Frame/RAM. The full config constructor, global5085b8 publication and
outer factory are the next native continuations.

Earlier experimental overlapping-stack branch files remain as history; the
final chain uses `live-config-stack-preserved-*` stages. Native/oracle execution
budgets are both three million to accommodate the full native2028-object loop.
The restore-only check passes with1,845,037 RAM bytes, both native pending
contexts and the unchanged config stack; guest execution is0 instructions.
