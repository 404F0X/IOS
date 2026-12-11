# Native configuration continuation

Hypothesis before execution: the retained native1cbc8 Frame and live config
stack can continue on the completed native pool Bus. Actual1cc00 publishes the
config before3b6fc/2b820 constructs the VM root through its real base/registry
lifecycle. Native allocations and geometry publishers run until the constructor
returns or an exact MMU input is missing. AT/PAR success is never supplied.

Only the new resource_pool_native checkpoint is a default RAM source. Config
keeps its original7d200000 live stack. Optional context uses an existing caller
Bus by alias and takes the same original config Frame without RAM transfer.
Cold first-use bytes, file initializers and serial DSB/ISB ordering are separate
explicit inputs, each admitted after saving the native missing boundary.

API: `continue_config(args, context=None, config_frame=None)` returns
`saved,bus,arch,frame,engine`. A supplied context is any restore_checkpoint
five-item tuple; pass the original config Frame explicitly if its saved metadata
belongs to a different caller. Use a distinct output directory for each context
input. The retained other caller Frame is also saved. `restore_checkpoint(...)`
restores this component's native boundary without guest execution.

## Executed native continuation

**964 new original instructions PASS** with complete GPR/SIMD/SP/PC/NZCV, own
RAM and ordered write bytes matched in Unicorn. Independent C checks cover the
new0x78 native allocation, page geometry/query VA and critical-section word.
No allocation/base return services are used. Old pool/bootstrap cases are not
executed.

Actual1cc00 publishes config **7817fd18→5085b8**, with entry count64 at+1b0.
Native940b4 returns VM object **78167b00**. The full VM constructor invokes
323c4/32e04 with the existing real registry and its callback mutex, then2b864
publishes **508718→78167b00**. Actual geometry publishers produce alignment8,
page bytes4000 and mask3fff; the registration flag5087c0 becomes1.

The exact stop is **PC967e8, wordd5087808, AT S1E1R,X8**, X8=**38000**,
SP=7d20fd50, DAIF80, translation critical word50a548=1. The query comes from
3b2a4's actual ADR of3b29c,95cf8's right shift by target literal14, then967e4's
left shift back to that page VA. The next input is this firmware execution
domain's EL1 mapping/translation result for VA38000. AT/PAR remain strict.

The VM constructor has not reached3b720 or config's1cc28 store to+100. The
64-entry dynamic table's real allocator/publisher/clear at1cc40/4c/54 follows
that return. The early config global is available while these fields remain
pending. Full native Frame/RAM/ordered accesses and every earlier missing input
are saved in Q/ane-config-native-chain; the original other caller stays at8570c.

For main-factory integration, retain its existing context tuple, construct the
original config Frame from the pool metadata, and call:

```python
config_frame = pool.restore_frame(abi, pool_saved['check']['configuration_native_prefix_frame'])
result = config_native_chain.continue_config(
    args, context=factory_context, config_frame=config_frame)
assert result[1] is factory_context[1]  # same Bus, no branch RAM transplant
```

Choose args.output under a new subdirectory for that new context input. The API
retains the supplied factory caller Frame and mutates the same Bus/architecture;
the paused config owns translation critical word1 at the AT boundary.
The restore-only check passes with1,845,086 RAM bytes and0 guest instructions.
