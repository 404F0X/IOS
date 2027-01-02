# Actual factory on native-allocated resource pools

`factory_native_chain.py` resumes the actual `3d2a0` caller on the same Bus
restored from `ane-resource-pool-native`. The parent has executed base/registry
initialization before callback registration, and has built all 1024 mutexes and
2028 semaphores through the target allocators. Parent instructions are not rerun.

The new caller uses its own `7d500000..7d510000` software stack. The full live
configuration-constructor stack and its pending Frame remain in the parent.
The enclosing native configuration and boot lifecycle are still unfinished.

## Result

`Q/ane-factory-native-chain/checks.json` records **4749 new original
instructions**, compared against original AArch64 execution for full Frame,
defined RAM and ordered writes. The actual allocation of `c8a8` bytes returns
receiver **7815b2d0**. Its first allocation also matches the independent
`method_heap_lifetime.c` model over the complete 1MiB method region and free head.
Allocation-return and base-constructor-return services are both zero.

The first new class guard at `5096d8` is encountered as missing input at
`85698`. Its cold zero is supplied as an explicit software S_ZEROFILL input;
the target `856a8` then publishes its initialized state. The existing registry
guard and callbacks are retained from their actual parent producers.

The actual factory continues through `323c4/32e04` and stops at **2300c**,
reading the missing owner singleton **5087a0**. The complete factory has not
returned and singleton `508878` has not been produced. That owner must be
constructed in this lifecycle before resuming the saved Frame.

## Restore

`restore_checkpoint(payload, artifact_root, directory)` returns
`(saved, bus, architecture, frame, native_engine)`. It restores the parent code
and current complete RAM overlay, explicit software DAIF, and pending Frame
without executing guest instructions. Checkpoints reference their parent by
relative path; preserve `ane-resource-pool-native` and its ancestor directories.

The inherited software bootstrap region, finite thread registry, DAIF and guard
inputs retain their parent provenance. Code is reusable across branches;
foreign RAM, successful service results and architectural contexts are not
imported.
