# kernel_task: native producer and AVD-Bus dependency

The target publishes `kernel_task@K+7ad2790` at **`K+8059160`**, inside
`task_init@K+8058f50..805927c`. This version uses a dynamically allocated
combined proc/task object. Public XNU `task.c:1135-1142` allocates `kernproc`,
obtains its task by adding `proc_struct_size`, and calls `task_create_internal`.
`bsd/kern/kern_proc.c:1578-1580` defines that pointer calculation. A static
`kernel_task_store` is not the producer used by this target.

Target production chain (addresses omit `fffffe0000000000`):

| PC | Actual operation |
|---|---|
|8053ac0|kernel bootstrap calls `task_init`; prior early-trace/log call remains part of its actual caller|
|8058f68|read committed `max_task_footprint_mb@ab9a9b4`|
|80590e0..90fc|read and round `proc_struct_size@ab35380` to task alignment 8|
|8059108|write `task_struct_size@ab56a40=0x660`|
|8059114|write combined size `proc_and_task_size@ab9a2a0`|
|8059130|call `zone_create_ext("proc_task",combined_size,0x02000001,id=24,NULL)`|
|8059138|publish actual returned `proc_task_zone@7a7a1b0`|
|805913c..9148|load zone self/stats, enter the target `zalloc_flags` allocation lowering at `8088eb0` with flags 4|
|8059150|publish allocation as `kernproc@7ad6100`|
|8059154..9160|load rounded proc size, add returned proc address, publish `kernel_task`|
|8059190|call `task_create_internal@805927c` with that actual task pointer|
|805919c|call `ipc_task_enable@801eda4`|
|80591d8|deallocate the task's initially created map|
|80591e8..91fc|load real `kernel_map@7ad2798`, PACDA using task+28/diversity5ef8, write task's map|

The bootstrap order is in `osfmk/kern/startup.c:493-537`: MACH_IPC startup
completion, pmap activation, mapping/machine/clock initialization, thread groups,
coalitions/ledgers and signing initialization precede `task_init`. Publishing
the pointer at `8059160` precedes completion of task creation and map association.

## Executed new prefix

Input is the existing AVD component Bus from
`Q/avd-community-provider-mapping/descriptor-map-entry.json`, whose map Frame
is paused at `865e3b8`. It has no complete boot ancestor. An explicit independent
`task_init` function component uses this same sparse RAM and existing AVD
software PAC profile, with a separate writable stack `850000..858000`.
This is a dependency diagnostic; the saved AVD map/provider/constructor Frames
remain pending.

**Six new target instructions PASS**, followed by the strict first read at
`8058f68`: missing 4-byte `max_task_footprint_mb@ab9a9b4`. The failing load does
not retire. Full GPR/Q/SP/NZCV, RAM and ordered accesses match Unicorn executing
the target words; independent readable C requests the exact same missing policy
field. Existing AVD bytes remain identical. The only new bytes are target-written
stack stores. No cold zero, zone, allocation, task or kernel_map is supplied.

The next dependency has an exact startup producer: actual original record
`ac70680`, DT spec `ab24f70`, callback `8730d20` reads
`/defaults:kern.max_task_pmem` with bootarg override `max_task_pmem` and targets
`ab9a9b4`. Source is `task.c:457` (`TUNABLE_DT_WRITEABLE`). The current ordered
startup branch is already blocked on authentic DT publication; its policy result
must be produced in the recipient lifecycle before task initialization proceeds.

## Files / continuation

`source.json` records the complete **203-word task_init body as static evidence**,
its native caller and exact compiler DT spec/fixups. The executable `map/` binds
the seven-word entry prefix through the missing load. Later task_init blocks and
its callees need binding when their genuine inputs become available.

`checkpoint.json.gz` is compatible with `policy_startup.restore(path,source,abi)`.
Restore `prior.State` and the saved `output_extents` for producer stack stores;
preserve `software_LAB_keys`, `pending_AVD_map_frame` and
`pending_AVD_provider_frames`. The current producer Frame is `8058f68/error1`,
while the retained descriptor map Frame remains `865e3b8`. `checks.json` records
the six-instruction result. Prior AVD, VM and startup experiments were reused
without execution. Another Bus's produced kernel_map is not part of this state.

```text
wsl -d Codex-AppleResearch -u researcher --cd <R-WSL>
  <venv>/bin/python -B research/typed_heap/kernel_task_producer.py --q <Q-WSL>
```

The command refuses to overwrite an already completed new-input result.
