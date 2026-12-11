# Exact kernel_task dependency of the retained H11 map

`Q/ane-driver-start-vm/dependencies.json` records a read-only examination of
`ane-driver-start-resources/current.json.gz`. The pending map Frame remains at
`865e3b8`, reading absent `kernel_task@7ad2790`, with descriptor `182e000` in X0.
Addresses below omit `fffffe0000000000`.

The exact target producer is **`task_init@8058f50..805927c`, STR at `8059160`**.
It rounds `proc_struct_size@ab35380`, creates `proc_task_zone@7a7a1b0`, obtains
a real combined proc/task allocation, publishes kernproc, then computes and
publishes `kernel_task=kernproc+proc_struct_size`. `task_create_internal` at
`8059190` and IPC setup follow. The final real map association reads
`kernel_map@7ad2798` at `80591e8`, PACDA-signs it for task+28/diversity `5ef8`,
and stores it at `80591fc`. Publishing the task pointer precedes its complete
initialization and map association.

Existing exact target bindings are reused from
`typed_heap/kernel_task_producer.py:61` and
`Q/typed-kernel-task-producer/source.json`; no kernel-wide scan is repeated.
The public source baseline `xnu-10063.141.1/osfmk/kern/task.c:1023..1169`
has the same combined allocation and map replacement sequence. The target is
10063.142.1~1; its original words determine exact offsets and instruction flow.

The current same Bus lacks all of:

- committed `max_task_footprint_mb@ab9a9b4`, the first task_init read at `8058f68`;
- native `max_mem@aba2ac0`, consumed by the nonzero footprint branch at `8059220`;
- `proc_struct_size`, `proc_task_zone`, `kernel_map`, and `kernel_task`.

Its real component PE publisher has produced BootArgs pointer `1230000`, whose
only known content is the accepted empty CommandLine at +6c. BootArgs+60 remains
absent. The existing policy producer record `ac70680`, spec `ab24f70`, callback
`8730d20` selects `/defaults:kern.max_task_pmem` plus bootarg override
`max_task_pmem`. The archived DT provides 5120 MiB, but that value has not been
committed by an ordered startup callback on this Bus.

This lifecycle begins at fresh driver postallocation construction and contains
explicit component CPU/thread and DT inputs. It has no completed ordered native
bootstrap/VM/zone ancestor. Public `osfmk/kern/startup.c:493..537` places MACH_IPC,
pmap activation, mapping/machine/clock setup, coalitions and signing before
task_init. The shortest next dependency is therefore the native boot-memory/VM
ancestor, including the missing max_mem and zone backing, rather than another
driver mapping method. Stop here as requested: **zero new guest instructions**,
all retained driver/descriptor/start Frames unchanged. No kernel_task pointer,
task object, map return value, policy default or other Bus RAM was supplied.
