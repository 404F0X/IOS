# Ordered pool producers before the channel consumer

`runtime_channel_all_pools_bootstrap_reference` restores the actual firmware
call order from `1DC84` through `1DCE0`:

1. `1DC84` passes the environment to `1DC88 BL1DEDC`.
2. `1DEDC` allocates and constructs `34960 ->347DC` ResourcePool. Its original
   `34880` store publishes `508758`; `1DF14` publishes environment+68.
3. The helper removes two actual mutex resources with `34A70`, stores them at
   environment+40/+48, and enters `33098` to register the real tree lock hooks
   `1E190`/`1E1C8` and their actual mutex argument.
4. The helper returns naturally to `1DC8C`. The caller allocates/constructs
   `34BF8 ->34ABC` SemaphorePool, publishing `508760` and environment+70.
5. It allocates/constructs `37378` SignalPool, publishing `508798` and
   environment+78, and reaches the natural boundary `1DCE0`.

The implementation reuses the existing pool constructors, object registry,
method/runtime boundary-tag allocation and environment hook algorithms. It
does not supply allocator returns, queue contents, resource pointers or
successful callee results. Constructor callbacks after hook installation
execute the real hook C on this same Bus. The serialized profile is explicit.

The new initial software ABI descends from the **initial** connected host
input, not from the active `11898` failure. It provides an environment object
with its inline name, the already declared parent registry, counts of 32 for
ResourcePool/SemaphorePool/SignalPool, and zero unpublished fields. It removes
the previous software mapper pool at `630000/631000/632000/633000`; the three
pool globals initially contain zero and are published only by constructors.
Runtime allocation's `50AE20` explicitly aliases the same `660000` heap used
by method allocation. Its initial `661000` free chunk is still 0x4000 bytes;
no expansion or alternate heap state is imported. The declared classification
inventory is `50A410=1`, base `50A420=661000`, span `50A428=4008`. All globals,
heap state, locks and registry nodes belong to this one software Bus.

Evidence: `../../ane-channel-pool-bootstrap/all-pools/checks.json` is PASS.
The newly saved original execution retires **44574 words**, then its one new
C execution matches **6593 ordered nonstack beats**, all **21260 declared
nonstack bytes**, Device state/receipts, DAIF and architecture actions. There
are **78 computed allocations**. Original publication values are:

| Value | Address |
| --- | --- |
| ResourcePool | `664FA8` |
| SemaphorePool | `664948` |
| SignalPool | `664318` |
| Environment heap mutex resource | `664DC0` |
| Environment tree mutex resource | `664DA0` |

The raw execution saves the natural `1DC8C` return before continuing with its
actual CPU/stack/RAM into Sem/Signal construction. The complete target is a
comparison view of those stages. A previously absent `9C330` branch word was
admitted as code and executed from its saved Frame; its preceding words were
not replayed. The initial raw target, code continuation, and second stage
remain separately saved. The new C result is cached before assertions.

The earlier independent Sem/Signal-only case remains in the parent output
directory: 22048 words, 40 allocations and 3243 nonstack beats, also first-C
PASS. It retains its earlier mapper-pool input. The `all-pools` ancestor is
the version supplied to the final combined consumer.

Files for composition:

- `all-pools/producer-input.json.gz`: full initial producer ABI and fixture.
- `all-pools/producer-target-complete.json.gz`: original output at `1DCE0`.
- `all-pools/consumer-original-input.json.gz`: saved original incoming host CPU.
- `all-pools/consumer-input-after-producer.json.gz`: that explicit incoming
  consumer CPU with this producer's actual RAM/Device/DAIF output. The caller
  supplies the function-ABI CPU handoff; no firmware CPU return to `7478` is
  claimed.
- `all-pools/source.json`: original code words/windows, with initial lineage.

The old Sem/Signal API and result layout are retained. The independent new
all-pools result contains the old `pools` result plus `resource_pool`,
`heap_resource`, and `tree_resource`. Link the new bootstrap C, existing
`environment_pools.c`, `object_registry.c`, `environment_hooks.c`, `sync.c`
and `timer.c`. Root owns subsequent same-Bus consumer execution and comparison.
The physical/main firmware Bus remains at its `88F4` hardware-read boundary.
