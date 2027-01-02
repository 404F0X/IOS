# TXM target logging and constructor continuation

Target UUID `fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34`, image base
`B=fffffff017000000`.

## Cold log initialization and SPTM image input

### Run from a saved producer input

In the existing analysis WSL environment, run one of the retained software
inputs with [monitor_session.py](monitor_session.py). This command builds
a temporary C library, calls [txm_monitor_session](monitor_session.h) and
prints a compact JSON summary. It requires the external firmware and
snapshot directories, including the predecessor's software CPU context.

```sh
python -B research/txm_log/monitor_session.py --phase handoff
```

| Phase | SPTM entry | Stores | Serialized tree | Nodes | Properties |
| --- | --- | ---: | ---: | ---: | ---: |
| caller | explicit current CPU at `75e3c` | 95 | 12,420 B | 17 | 267 |
| constructor | saved `75d50` call | 103 | 18,728 B | 21 | 344 |
| handoff | saved `75d50` call in the handoff series | 103 | 18,832 B | 21 | 346 |

Each of the two longer inputs preserves its initial registers. The first
eight stack stores and the remaining 95 stores share one private view.
The observed 595 memory operations match 2,715 original instructions per
input. All 392 bytes of the resulting argument block match. The publisher
rewrites 128 bytes of its 144-byte shared region and retains the other 16.

The session reads the complete tree up to the end of the serialized root.
Its extent and the current record from the producer feed the CPU reader.
The record matches slot 0 and the unique CPU node with ID 0. The tree
declares `waiting`. Runtime status of the other nine slots is unknown.
XNU and TXM independently publish the same 124 configuration bytes and
one ready byte. Only bytes marked in `kernel_written` belong to this copy.

The default command uses an empty list, zero feature and extra fields,
and 2,049 entries. With a known nonempty caller list the first record
request stays pending. A missing list is reported separately. The session
stops the producer before the timer and runs the consumer ABIs against that
view. The optional AP copy uses the same view. Cross-domain entry remains
a separate operation.
The AP baseline uses the matching 21G93 kernel instructions pinned in
[`research/recovery`](../recovery). SPTM and TXM are bound to 21G101.

For the two `75d50` inputs, `--saved-counter` selects the explicit software
counter already declared in the corresponding tail fixture. This continues
seven more instructions on the same private memory. The return reads the
eight words saved at entry, restores the 64-byte frame and reaches `75d54`.
The two runs agree with their respective original register and memory
observations. The older `caller` entry has no saved constructor frame.

`--cpu-fields` resumes that returned frame until `75de8`. Six reads of
the retained software CPU state select the current record. The original
and C both store a byte at `+0x410`, a word at `+0x440` and a byte at
`+0x438`, in that order. The record belongs to slot 0. Readback yields
4, 0 and 5 respectively. The device tree's `waiting` label is a separate
declaration. The first following register write is outside this interval.

```sh
python -B research/txm_log/monitor_session.py --phase handoff --saved-counter --ap-copy --compare-firmware
```

`--compare-firmware` copies the two existing log records before the model
lookup. Only the second diagnostic sees the 299,284-byte j717ap file. A
private copy clears the 86 property length markers, while the original file,
SPTM tree, CPU selection, XNU configuration and primary log stay independent.
The saved tree has no model and adds two records, including the fallback to
class 1. The projected template identifies `iPad16,3` as class 2 and adds one
record. The latter run matches the 4,157-instruction device fragment and
all 81,920 bytes of log and table storage. No template data is installed
into the main startup path.

### Composed numeric state

`--state` enables the saved software counter, current CPU continuation,
AP copy, public VM prefix, caller accounting and the numeric state readers.
It supports the retained `constructor` and `handoff` inputs.

```sh
python -B research/txm_log/monitor_session.py --phase handoff --state
python -B research/txm_log/monitor_globals_check.py
python -B research/txm_log/monitor_state_check.py
python -B research/txm_log/monitor_connected_check.py
```

[monitor_boot_origin.c](../vm_bootstrap/monitor_boot_origin.c) reads the
SPTM header and its BootArgs source directly from the current publication.
The AP and tree readers use this origin independently of the TXM catalog.
[monitor_slot_fields.c](../vm_bootstrap/monitor_slot_fields.c) reads five
fields from each of ten allocated records. The three current CPU stores
carry their retired PC, translated physical address and value from the
same publication. Other values retain snapshot provenance. Field values
and the number of allocated records carry no inferred CPU online state.

The [CPU declaration reader](../vm_bootstrap/monitor_cpu_inventory.c)
also walks every direct child of the unique `/cpus` node. Its full
10,532-byte subtree matches the unmodified j717ap file in both retained
inputs and both independent snapshots. No property-length markers occur
inside that subtree. The software trees incorporate the template CPU data.

| Name | cpu-id | reg | Declared cluster | state |
| --- | --- | --- | --- | --- |
| cpu0 through cpu5 | 0 through 5 | 0 through 5 | 0, E | waiting |
| cpu6 through cpu9 | 6 through 9 | 256 through 259 | 1, P | waiting |

The current-record reader matches `reg` to the observed affinity. Neither
the child index nor `cpu-id` supplies an affinity for the other records.

### XNU receives the CPU subtree

```sh
python -B research/txm_log/monitor_session.py --phase handoff --ap-topology --compare-firmware
python -B research/txm_log/monitor_session.py --phase handoff --ap-topology-rows --compare-firmware
python -B research/vm_bootstrap/monitor_cpu_args_check.py
python -B research/txm_log/monitor_cpu_rows_check.py
python -B research/txm_log/monitor_cpu_identity_check.py
```

`--ap-topology` includes `--state`. The [platform adapter](../vm_bootstrap/monitor_cpu_pe.c)
starts with the AP copy and cold storage. PE publishes the tree pointer,
capacity, end and ready flag. SecureDT looks up `/cpus` and a separate
skip-tree call measures its 10,532-byte extent. The [first-row adapter](../vm_bootstrap/monitor_cpu_first.c)
uses these results to read the subtree through this session's published regions.
The independent
[XNU row builder](../vm_bootstrap/pmap_bootstrap_cpu_selection.c) starts
with the saved 21G93 cold declarations. It reads `cpus` and `cpumask` from
the AP's own copied command line and stops before the first registration.
The [argument check](../vm_bootstrap/monitor_cpu_args_check.py) compiles
the two original queries from the local `xnu-10063.141.1/pexpert/gen/bootargs.c`.
Both software inputs select the defaults of ten slots and a full mask.

The [original kernel run](../vm_bootstrap/monitor_cpu_pe_target.py) starts
from the corresponding saved target publication. COPY and PE initialization
use separate entry frames and share the output bytes. The parser sees the
original reservation of 311,296 bytes. Only the serialized tree is supplied.

| Input | Serialized bytes | Start of `/cpus` | Instructions to first registration |
| --- | ---: | ---: | ---: |
| constructor | 18,728 | 4,852 | 17,768 |
| handoff | 18,832 | 4,956 | 17,796 |

`--ap-topology-rows` preserves the first CPU0/E stop separately and runs the
ordinary row and cluster-offset calculations as independent function segments.
The [comparison](monitor_cpu_rows_check.py) checks the 1,152-byte AP copy,
each 1,456-byte observation window, the configuration flag, the iteration state
and both final offsets. The original kernel and C implementation each carry
their own memory forward. No registration is executed or given a return.

All ten nodes declare `waiting`. In `osfmk/arm64/machine_routines.c` lines
966–980 and 1044–1053, a `running` node identifies the boot CPU and the
last slot is reserved until it appears. These inputs produce six E rows
and three P rows. The node with physical ID 259 is visited and skipped.
The last slot retains its cold bytes, both boot pointers remain empty and
cluster offsets are 0 and 6. The device's online CPU set remains unknown.

The next [publication](../vm_bootstrap/monitor_cpu_revision_target.py) writes
the default chip revision `0xff` and moves the search cursor before the load
of `boot_cpu` at `815C304`. Both inputs match all 112 bytes captured from
the topology info address, the location of `arm-io` and the cursor. The two original paths take
2,309 and 2,391 instructions respectively.

### From the AP copy through platform identification to libsptm

The [arm_init comparison](monitor_cpu_identity_check.py) gives the original
kernel one entry frame at `814F6D8`. It reaches `814F82C` after 59,411
instructions on the private firmware projection. The target does not reload
a saved register frame between calls. The C path passes the copied addresses
and the PE frame between components. This comparison covers the following
outputs and ordered accesses.

| Stage | Original instructions | Matched data |
| --- | ---: | --- |
| COPY | 442 | 1,152 BootArgs bytes and 392 SPTMArgs bytes |
| Inline CPU initialization | 58 | All 1,072 bytes of BootCpuData |
| PE call site | 3 | Copied BootArgs pointer in X19 and first argument set to zero |
| PE including its tail call | 58,852 | SoC, clock, names, chosen properties, configuration, restored registers and SP |
| libsptm call site and initialization | 56 | 36 ordered reads and writes, 124 payload bytes and one ready byte |

PE returns to `814F824`. The subsequent call consumes the restored X20
and reads the AP's copied SPTMArgs. Its 125 written bytes and write mask
agree with the session's independent XNU configuration reader. The original
handoff has its own result and stops before the PE return. The configuration
reader can also run in isolation, so its ready flag alone does not establish
that PE returned on that input. The next timer register operations are
outside this segment.

The saved handoff stops at a missing `arm-io/device_type`. The clock
does not return and both name buffers retain their initial bytes.
With `--compare-firmware`, the same AP and TXM consumers can also read a
separate 299,284-byte projection of the J717AP file. The original handoff
and the projection keep separate outputs. The [clock and name comparison](monitor_cpu_identity_check.py)
uses the same software lookup input as the AP topology parser. The original
clock call takes 45,053 instructions and both root searches take another
2,590. C matches all 200 clock bytes, 64 SoC bytes, 48 name bytes, the
8-byte final cursor and 417 ordered non-stack accesses in the searches.
XNU reads `J717` and `iPad16,3`. TXM reports identity 2. No CPU node
declares `running`, so the 24 MHz timebase and the bus and CPU frequency
fields come from the kernel's defaults. They are not hardware measurements.

The [original PE call](../vm_bootstrap/monitor_cpu_chosen_target.py)
accounts for 58,852 instructions, including
8,637 instructions for `/chosen` and 2,416 for the configuration tail.
The C model agrees on all four property destinations (144 bytes), 1,077
ordered non-stack accesses during these queries, 158 outer accesses in
the tail, eight restored registers and the caller's SP. The firmware
version uses a 128-byte destination including its NUL terminator. The
three configuration options are absent and the root has no
`target-is-fpga` property. The resulting configuration mask is 0 and
the CPU factor is 1. The parser is compared separately with the public
XNU function on 24 configuration and 18 topology cases. Compact output
omits the command, chip identifier, values from `/chosen` and raw memory.

### Boot CPU timer and WFE event stream

Run the session or the [comparison](monitor_arm_timer_check.py) under the
research WSL interpreter.

```sh
python -B research/txm_log/monitor_session.py --phase handoff --ap-timer record
python -B research/txm_log/monitor_arm_timer_check.py
```

`--ap-timer` includes the AP rows and firmware comparison. It keeps the
saved handoff's missing property separate from the firmware projection.
The [C implementation](../vm_bootstrap/monitor_arm_timer.c) reads the
AP command via the platform boot pointer and the timebase from the PE
clock. The absent `wfe_events_sec` option selects 1,000,000 events/s.
At the default 24 MHz this gives 24 ticks. Rounding to 32 ticks and
selecting the falling edge gives `arm64_eventi = 4`. The target ORs
`0x4f` into the previous counter control value, preserving its other bits.

| Mode | Last observed operation on the projection |
| --- | --- |
| `strict` | First implementation-defined timer write pending at `814F830` |
| `record` (default when the flag is bare) | Two writes recorded, index published, counter control read pending at `814F850` |
| `software` | The modeled counter starts at zero, reaches `0x4f` and resumes at `814F860` |

The [original kernel run](../vm_bootstrap/monitor_wfe_target.py) continues
in the same frame from COPY through the timer, 59,843 instructions in
total. The last 432 agree with C on four selected memory accesses, five
register/barrier events, the stop and SP. Unicorn executes the architectural
ISB and counter instructions. A recording device accepts the Apple writes
without simulating their hardware effects. Eight separate controls include
nonzero prior bits, missing inputs, option bounds and the invalid index
branch. The saved handoff supplies no native counter control value.

The [public comparison](../vm_bootstrap/monitor_wfe_public_check.py) builds
the original XNU 10063.141.1 parser and `wfe_timeout_configure` on the host.
All 75 defined cases match. Zero ticks and signed shifts outside the C
expression's defined range are excluded from this reference. See
`osfmk/arm64/sptm/arm_init_sptm.c:646–651` and
`osfmk/arm64/machine_routines.c:2362–2476`. The public Apple timer
configuration body is empty, so the two preceding writes come from the
target instructions.

### Boot CPU matrix features

```sh
python -B research/txm_log/monitor_session.py --phase handoff --ap-matrix
python -B research/txm_log/monitor_session.py --phase handoff --ap-matrix 0xf
python -B research/txm_log/monitor_arm_matrix_check.py
```

The first command completes the software timer and stops on the first
unavailable AMXIDR read at `815E2F4`, with neither AMX word published.
The second supplies a **synthetic** Apple feature mask. All output for
this stage is under `xnu_firmware_matrix`. The projection supplies the AP
command. It supplies no measured CPU feature values.

The [boot CPU implementation](../vm_bootstrap/monitor_arm_matrix.c)
follows the call with `is_boot_cpu=true`. The public XNU body is empty.
The [target reader](../vm_bootstrap/monitor_matrix_target.py) checks the
two diagnostic strings beside `machine_routines_apple.c`, which identify
AMXIDR. The kernel tests bits 5–15 for unknown features, then selects
the highest set bit among bits 0–4. It publishes a one-based level and a
second word capped at four. The latter's original symbol is unknown.
Only levels 1–4 pass the low MPIDR byte to the extra Apple write.
The frame is restored before the tail call that writes ACTLR.

On return, `arm_init` reads the AP command again. The kernel's
`enable_sme` variable starts as the byte 1. Zero skips the feature
query. Otherwise XNU publishes bits 27–24 of ID_AA64PFR1_EL1 and
uses the nonzero case to configure SME. The continuous comparison
uses Unicorn MAX's own architectural reads. Separate controls can
record the SME register operands that this CPU cannot execute.
The model covers instruction selection, register operands and memory
publication. Execution of AMX and SME arithmetic is outside this scope.

### Page size and the first CPU registration argument

After a completed matrix stage the session emits
`xnu_firmware_registration`. The [continuation](../vm_bootstrap/monitor_arm_registration.c)
accepts the observed default options and uses the same AP boot pointer
for all five lookups. This target stores 14 in both page-shift locations,
giving 16 KiB kernel pages and 16 KiB pages advertised to 32-bit tasks.
The parser obtains a fresh `/cpus` pointer on the projected tree. Its
offset is 22,024 bytes, compared with 4,956 on the saved handoff.
The C lookup uses a separate skip-tree call to bound the 10,532-byte
subtree. The original CPU parser runs directly on the complete projection.

The [comparison](monitor_arm_registration_check.py) keeps the same
software timer, AMXIDR input and two relocated array pointers. The
1,456-byte memory span has several owners.

| Bytes | Owner |
| ---: | --- |
| 1,200 | Ten CPU slots |
| 144 | Two cluster slots |
| 88 | Topology information through the three cluster-type counts |
| 4 | Adjacent `arm64_eventi`, already written by the WFE setup |
| 20 | Other captured bytes, preserved verbatim |

See `osfmk/arm/machine_routines.h:443–458` and
`osfmk/arm64/machine_routines.c:155–177`. The two paths agree on all
1,432 topology bytes. The independent row experiment retains the cold
event index. The continuous invocation carries the timer's value of 4.
The parser consumes one mask bit for CPU0, leaving 63 set bits on its
stack. Its original option and its current iterator are separate fields.

The full run takes 84,164 original instructions, including 1,182 from
the end of matrix setup to the topology call and 22,702 inside the parser.
The live C result matches the whole window, configuration byte, 16 bytes
of cluster offsets, iteration state, SP and CPU0 argument. Execution stops
at the first registration call at `815B890`. Later independent rows and
the revision check have their own entry frames.

### First CPU registration call

```sh
python -B research/txm_log/monitor_session.py --phase handoff --ap-matrix 0xf --ap-cpu-request strict
python -B research/txm_log/monitor_session.py --phase handoff --ap-matrix 0xf --ap-cpu-request software
python -B research/txm_log/monitor_cpu_request_check.py
```

The [call adapter](../vm_bootstrap/monitor_cpu_request.c) consumes the
physical number from CPU0's row, its logical index, the relocated row
address and the topology parser's stack. The earlier registration result
remains available as the state immediately before the call. The
`xnu_cpu_request` field gives the later state inside the XNU entry code.
The non-stack inputs in this comparison come from the same projection.

The strict profile preserves the first unavailable thread register read.
The software profile permits the architectural thread register on Unicorn
MAX. Both use the original two return-address instructions on their own
guest CPUs. The comparison includes the six saved words, their write order,
the frame pointer and the stack pointer. The compact result omits register
contents and stack data. Strict mode retires 14 additional instructions.
The software CPU reads a zero thread pointer and retires 16, totaling
84,180 since COPY. It stops at the unavailable GXF status read, before
entering the monitor. No CPU registration response is provided.

### TXM published fields and branch writes

[monitor_globals.c](monitor_globals.c) reconstructs the numeric stores
through the ordinary startup and caller accounting fragments. Both saved
inputs match 51 original stores in order and value. These comprise 38 cold
stores, nine metadata stores and four accounting stores. The 318 stored
bytes cover 267 distinct bytes, with 113 unwritten bytes in the selected
380-byte windows. Reads that include an unwritten byte fail and preserve
the receiving buffer. These windows cover selected globals, with their
other bytes and later execution still open.

At the array return the session reads 98 bytes in 15 transfers from the
written globals. These provide the log state, table pointer and count,
and the two configuration references needed for the later region lookup.
The recipient takes effect only after the last required byte is available.
Startup metadata and both diagnostics use these recovered fields. The
command-length reader uses the published slot directly, with five region
reads totaling 65 bytes. The standalone command test covers publication
as a separate entry.

The [handoff trace](boot_timeline_target.py) records three event classes.
Twenty numeric writes precede the first two software request returns,
then 14 writes precede two more returns. Another 13 writes include the
last four cold stores and nine initializations before 101 device-tree reads.
Four more request returns alternate with four counter stores. For comparison,
the C observer counts vector reads in lanes of up to eight bytes. With one
byte absent at the final address read the earlier 47 writes and the range
length remain available. The caller has issued no follow-up requests there.

The independent [diagnostic write model](monitor_diagnostic_writes.c)
matches 97 bytes on the runtime tree and 89 on the projected template
through the existing device-table boundary. The comparison expands each
vector store into ordered bytes and checks the instruction, destination,
and value. Counts of eight-byte lanes are reported separately from guest
memory hooks. Both branches have their own buffers and counters.

The command diagnostic independently reads the named TXM BootArgs source,
reports length 16 using two vectors, and returns counts and stops. The AP
uses its separate SPTM BootArgs copy. Command text stays out of reports.

The cold log remains at two completed records. Runtime-tree diagnostics
copy that state and finish with four records. Firmware-template diagnostics
use a separate copy and finish with three records. The independent guest
comparison checks the 576-byte cold state and 81,920-byte backing, then
restores one guest snapshot before each diagnostic. This corrects the
earlier combined result that attributed diagnostic records to cold startup.

The original store observations and the C comparisons use software input
contexts with target firmware instructions. Hardware entry and the pending
monitor-side services remain outside this execution.

### Normal metadata lookup

An empty caller list reaches `cold.stop = 20894`. Before the separate
device diagnostics, [monitor_start.c](monitor_start.c) passes the live DT
and table state to [the sparse reader](model_bus.c). It follows two path
components, skips an earlier sibling subtree and reads the length before
the address of the 16-byte range descriptor. Both long inputs match the
1,635-instruction guest fragment through `startup_metadata.stop = 1cf9c`.
The 101 ordered reads touch 230 distinct DT bytes. Withholding the last
eight bytes preserves the length and stops at the address read. The query
produces 48 bytes of initialized globals and a 64 KiB range. It stops
before the service and never reads the referenced contents.

With `--page-accounting`, the caller projection is reported separately from
the stop above. [monitor_range.c](monitor_range.c) matches the range against
all 22 named SPTM descriptors and all 11 translation rows. Exactly one
image and one row cover the range. The four pages fill the named
`TrustCache` allocation through its exclusive end.

[monitor_account.c](monitor_account.c) starts with the counter read from
that TXM image. In each long input the next 249 original instructions issue
four requests. The counter advances from zero in 16 KiB steps. The lookup
reads 15 row fields and returns a 24-byte descriptor at `1cfa0`. All four
request argument lists, the counter sequence and the descriptor match. The
observer records requests only. It supplies no monitor-side effects or
module data. The descriptor length expresses the page allocation. The
standalone IPSW file has a separate, shorter length.

`--ap-copy` resolves the stored BootArgs copy using the SPTM image
header in the shared catalog. The address of SPTMArgs comes from the live
publication. The AP fragment copies 1,152 and 392 bytes respectively,
publishes four globals and saves its own stack pair. The later XNU
initialization ABI takes the returned local Args pointer. It reads the
four-byte version and 124 bytes of data, and publishes the data plus one
ready byte. The intermediate calls between these two AP fragments are
still outside the session. The independent exit snapshot is used only
for comparison.

The original 1,160-byte source spans the 736-byte revision-2 object and
424 caller-supplied bytes. The AP copy includes 416 of those trailing
bytes. Its `+0x478` capacity field lies in that software tail. The
revision-2 field at `+0x2d8` belongs to a different layout. See
[the layout classifier](../vm_bootstrap/monitor_boot_layout.py).

### VM handoff from the private XNU recipient

The VM entry takes an explicit uncapped software ABI. `--vm-prefix public`
includes AP COPY, exposes only the first 736 BootArgs bytes to VM, and
reports the precise eight-byte dependency at `814ff3c`. The public path
has written 40 global bytes and 96 stack bytes at that point. Its status
is 1 even when the containing session successfully reproduces the stop.

`--vm-prefix compare` additionally runs a separate VM invocation with the
copied software tail, the local configuration's actual write mask and the
same SPTM region table. This reaches `8150028` after 163 guest instructions
in the standalone comparison. The 17 global words and 112 stack bytes
come from the software example. Hardware capacity remains unknown.

```sh
python -B research/txm_log/monitor_session.py --phase handoff --saved-counter --cpu-fields --vm-prefix compare --compare-firmware --page-accounting
```

```sh
python -B research/txm_log/monitor_constructor_publication_check.py
python -B research/vm_bootstrap/monitor_boot_cpu_check.py
python -B research/vm_bootstrap/monitor_boot_cpu_c_check.py
python -B research/vm_bootstrap/monitor_kernel_config_check.py
python -B research/txm_log/monitor_session_check.py
python -B research/txm_log/monitor_return_check.py
python -B research/txm_log/monitor_current_check.py
python -B research/vm_bootstrap/monitor_vm_prefix_check.py
python -B research/txm_log/monitor_vm_session_check.py
python -B research/txm_log/boot_metadata_target.py
python -B research/txm_log/boot_metadata_check.py
python -B research/txm_log/boot_account_target.py
python -B research/txm_log/monitor_range_check.py
python -B research/txm_log/monitor_account_check.py
python -B research/vm_bootstrap/monitor_copy_source_check.py
python -B research/vm_bootstrap/monitor_kernel_copy_check.py
python -B research/vm_bootstrap/monitor_boot_recipient_check.py
python -B research/vm_bootstrap/monitor_boot_layout_check.py
python -B research/vm_bootstrap/monitor_tree_projection_check.py
python -B research/txm_log/monitor_compare_check.py
```

### Entry, region lookup and following allocation

`cold.c` adds the caller at `2077c`, the member copies at `41e30`, the
region lookup at `42218` and the eight-byte element array at `18b38`.
The first and second allocations use the saved SPTM region table directly.
The 11 rows are read independently from each physical phase. The test
compares the original and C reads in order. It supplies a starting location
in the AVAILABLE region. The lookup result is computed on both sides.
The original isolated test records requests at `215fc`. The joined tests
below execute the wrappers and record the external page requests at `58058`.

The integrated run in `monitor_shared_check.py` executes the SPTM
`76024..760f0` publisher on the saved physical slot phase. The independent
C publisher consumes its own phase. Both yield identical output and 34
ordered memory accesses. The harness transfers 144 bytes from SPTM Args
at +0xd0 to the TXM object at +0x68. The version and region pointers thus
come from the producer. Its three input registers and the transfer itself
remain explicit. This run covers 51 SPTM instructions and 9,170 TXM
instructions for the 2,049-element case.

For a zero input list the caller reaches `20894`. The second allocation
rounds 2,048 elements to 16 KiB and 2,049 elements to 32 KiB. The largest
accepted count of 65,535 uses 512 KiB. The array and log start filled with
0xa5 so the comparison covers zeroing. The array count, base and allocation
cursor come from separate stores. The cold prefix hands nonempty lists to
`records.c` at `20808`.
The supplied counts, start address and boot object remain software inputs.

### Shared slot table and caller-owned startup records

The later j717ap snapshot contains a 12,420-byte serialized tree and 100
previously allocated pages. The fixture starts its arena after those pages.
`monitor_topology.py` ties the firmware CPU subtree to the saved bytes and
the ten table writes. CPU 0 is the registered boot processor in this snapshot.
The shared publisher stores a pointer and the literal 10. The import copies
both into the version 3 configuration. `monitor_slots.c` follows this
publication in each saved image. Forty reads recover ten entries and their
three previously stored fields. This is an offline reader of the SPTM table.

The TXM list count comes from a separate caller field. With the shared word
fixed at 10, input lengths 1 and 10 produced 1 and 10 initialized records
respectively. Both tests use software list storage. Each record request ends
at `2084c`. A distinct post-service fragment at `20850` clears 944 bytes,
reserves a 16 KiB workspace and stores four fields including the byte index.
The ten-item sample compares 163,840 bytes of caller storage and accounts for
224 KiB of arena use across the log, ten workspaces and the final array.
The record service and the earlier page service remain external.

For one record, execution continues from the array return through the next
1,599 instructions to `1cf9c`. The reference reads the saved runtime tree
under the chosen memory map. Its 64 KiB range agrees with the four-page
descriptor in each SPTM image. The comparison covers 97 original tree reads,
48 bytes of initialized global state and the next call arguments. The range
contents and the next service are outside this comparison.

```sh
python -B research/vm_bootstrap/monitor_topology.py
python -B research/txm_log/records_check.py
python -B research/txm_log/boot_range_check.py
python -B research/vm_bootstrap/monitor_slots_check.py
```

### Constructor output, input provenance and file boundary

Two inputs now come from SPTM constructor execution. Each actor uses its own
RAM and image descriptors. `monitor_constructor_input.py` locates the named
BootArgs, DeviceTree, TXM-ro and TrustCache records in the 40-byte inventory.
It keeps that inventory separate from the 24-byte translation table.
`boot_input.c` builds the software input fields from the published data.
The command-line field uses the saved revision-2 carrier and the
[pinned m1n1 layout](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/tgtypes.py#L32-L55).
The command pointer connection, the list, the test arena and the copy into
the TXM entry structure are explicit software choices.

| SPTM source | Serialized tree | Pool pages already used | TXM test list | Page requests |
|---|---:|---:|---:|---:|
| j717ap caller from `75e3c` | 12,420 B | 100 | 0 | 8 |
| Saved `new-source-abi` constructor | 18,728 B | 133 | 10 | 18 |

In the second snapshot 128 of 144 shared bytes were written by the constructor.
The other 16 retain their existing values. The command-line length is 16 in
both software carriers. An independent diagnostic call reads this length
through the actual published pointer. Neither test exports the command text.
The nonempty run now executes the original request wrapper through `22890`.
Each target and C lookup translates all ten record addresses back to their
expected physical locations. The ten service gaps before `20850` remain.
The external page requests have no simulated monitor-side effects.

Both file runs produce the same 24-byte range descriptor and then reach the
same diagnostic at `20bdc` with argument `25` (hex). The four-page allocation
is 65,536 bytes. The saved file has 62,976 known bytes. Reads cover the first
eight bytes only. The final 2,560 bytes remain unknown.

The [IPSW file parser](https://github.com/blacktop/ipsw/blob/3131ba714bbfa1c6b3b75998b637d265621fbae7/internal/commands/fw/trustcache.go#L94-L99)
and its [v2 record type](https://github.com/blacktop/ipsw/blob/3131ba714bbfa1c6b3b75998b637d265621fbae7/internal/commands/fw/trustcache.go#L165-L171)
account for the entire standalone module, a 24-byte header and 2,623 entries
of 24 bytes. The [XNU baseline](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/sys/trust_caches.h#L58-L65)
describes a separate iBoot directory. Its first entry cannot be read as a
valid location from the standalone module. The target diagnostic is a
reproduced input mismatch. Native directory contents and a successful
continuation through that stage remain unavailable.

```sh
python -B research/txm_log/boot_input_check.py
python -B research/txm_log/caller_records_check.py
python -B research/txm_log/boot_extent_check.py --phase caller
python -B research/txm_log/boot_extent_check.py --phase constructor
```

### One SPTM exit, two consumers

[The AP and TXM comparison](../vm_bootstrap/monitor_ap_input_check.py) consumes
the positive handoff under `sptm-boot-entry-targets/new-source-abi`. This
third snapshot has an 18,832-byte serialized tree. Its exit X1 points to a
monitor copy whose first 736 bytes agree with the named BootArgs image. X2
points to the 392-byte SPTMArgs. Each actor reads its own saved memory.

The AP copy, libsptm call site and VM prefix execute 442, 56 and 163 original
instructions. The VM prefix translates its root through the 11 published
regions. TXM executes 9,202 instructions to the diagnostic boundary with
four external page requests. Each consumer reads the version and copies
the same 124 bytes in the same order, then sets one ready byte. Padding
is excluded. The AP fragments have separate entry points.

[The independent name-query comparison](../vm_bootstrap/monitor_platform_model_check.py)
isolates two root searches and the TXM diagnostic. The software tree
has three root properties. XNU leaves both name buffers untouched and
TXM logs the absence of a model before reporting its default identity 1.
The 299,284-byte j717ap file with 86 property-length markers cleared on
a private copy yields `J717`, `iPad16,3` and TXM identity 2.

[The carrier comparison](../vm_bootstrap/monitor_carrier_layout_check.py)
distinguishes the pinned writer's revision selector from the XNU header
constants. The r3 source has 1,152 bytes. SPTM asks for 1,160 bytes and
stops at the absent final pointer. Only 1,096 distinct destination bytes
have been written. [The AP consumer](../vm_bootstrap/monitor_carrier_ap_check.py)
needs bytes 1,144–1,151 for the actual memory size. In the longer r2 test
fixture those bytes belong to the explicit caller trailer. No physical
device capacity can be inferred from either sample.

[The TXM length reader](command.c) uses two 16-byte reads in each case.
The named r2 and published r3 inputs read offsets [96,128). The separate
r3 destination reads [104,136) because its address has different alignment.
All report length 16. The r3 pointer is an explicit consumer argument.
Only summary counts and ranges are included in the compact archive.

```sh
python -B research/vm_bootstrap/monitor_ap_input_check.py
python -B research/vm_bootstrap/monitor_platform_model_check.py
python -B research/vm_bootstrap/monitor_carrier_layout_check.py
python -B research/vm_bootstrap/monitor_carrier_ap_check.py
python -B research/txm_log/command_check.py
```

### Read-only physical snapshot API

[`txm_monitor_start`](monitor_start.h) takes a physical byte reader, the
monitor base and argument address, and two physical locations from the
producer's count and first region reads. It opens the saved 24-byte region
records, follows the named image inventory and builds the TXM input. Features,
the extra argument, list address, record count and table size belong to the
caller. The reader never writes backing memory.

The caller, constructor and exit snapshots each have 11 regions and 22
images. The caller view includes 95 retired writes from its two fragments.
Both file identities match the in-memory Mach-O headers on 21G101.

| Image | LC_SOURCE_VERSION | Header and commands | UUID |
| --- | --- | ---: | --- |
| SPTM | 194.140.9.0.1 | 1,848 B | d7b130b0-aa5f-3650-9f39-44c9a423826e |
| TXM | 89.120.2.0.0 | 1,936 B | fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34 |

With zero records the startup fragment reaches `20894`. The model lookup
then runs at its separate ABI. A nonempty list stops at `20808` with two
page requests recorded and the unused table intact. Inspect the stage,
component result, memory status and stop in the returned structure.

The private j717ap projection compares the 248-byte input and 576-byte C
state against an independent component run, including its guest field
checks. All 81,920 bytes of log and table storage, including unused space,
match the target execution. The model lookup reports identity 2. On the
AP side, the isolated clock check below omits the lookup helper input
to measure its first dependency. The integrated comparison above supplies
the saved software input and preserves the original handoff's missing
`arm-io/device_type` separately.

```sh
python -B research/txm_log/monitor_input_check.py
python -B research/txm_log/model_bus_check.py
python -B research/txm_log/monitor_start_check.py
python -B research/txm_log/monitor_firmware_check.py
python -B research/vm_bootstrap/monitor_platform_clock_check.py
```

### Fresh SPTM publication and the first TXM list item

[`vm_monitor_publish`](../vm_bootstrap/monitor_publication.h) starts at the
saved current-CPU ABI at `75e3c`. The C producer builds its arguments and
shared configuration on a private list of physical stores. Later reads
prefer the most recent covering store, including partially overlapping
writes. The source accepts reads only. Release the returned view with
`vm_monitor_publication_release` after the consumers finish.

The two fragments up to `760f0` reproduce the 587 ordered accesses from
2,704 original instructions. Their 95 stores transfer 701 bytes in total.
The external architecture provider handles 80 actions. The timer read
and the route into this ABI are outside the run. The original execution
records are opened only after C has produced and consumed the view.

The slot reader and TXM use `vm_monitor_published_read` directly. Ten
preallocated slots coexist with a caller-selected list length of zero,
one or ten. [The list API](monitor_start.h) reads the first word on a
separate caller bus. If missing, `waiting_for_list` is set at `20808`.
With a word available, four region reads resolve the first record. Both
nonempty examples match 113 original instructions up to the pending
16 KiB request at `22890`. The caller records and table are untouched.
The independent post-service fragment described above remains separate.

```sh
python -B research/vm_bootstrap/monitor_physical_slots_check.py
python -B research/txm_log/monitor_records_check.py
python -B research/txm_log/monitor_publication_check.py
```

### Device model

`monitor_tree_check.py` reads an entire 1,888-byte analysis tree within
the 3,664 known bytes in the SPTM reservation. Its six nodes and 33 properties
omit the root model. The independent j717ap file has 371 nodes and 4,576
properties. Repeated paths count as separate nodes on the wire.

`model_check.py` uses the cold state at `20894` for a separate constructor
call at `1b23c`, ending at `1b258`. Its original and C consumers read the
root and append to the existing log. Missing model emits a diagnostic
and produces the default value 1. In a separate copy of the 21G101 template,
clearing 86 property-length marker bits leaves the model bytes unchanged.
The actual iPad16,3 string selects class 2. No missing property is copied
into the saved analysis tree. The intervening constructor calls are pending.

[`model_layout.c`](model_layout.c) continues the two observed device
classes for 24 instructions to the next helper at `1b324`. The saved
tree and private j717ap template select different file-backed tables.
The comparison covers all 69 read bytes and 80 written bytes in order,
including both links and a full 384-byte state window. An unavailable
final vector leaves the first 32-byte pair committed and both links absent.

```sh
python -B research/vm_bootstrap/monitor_tree_check.py
python -B research/txm_log/cold_check.py
python -B research/txm_log/model_check.py
python -B research/txm_log/model_layout_check.py
python -B research/vm_bootstrap/monitor_shared_check.py
```

### Earlier isolated log entry

`start.c` covers the serial path from TXM offset `207b0` through `207f0`.
The caller supplies a boot object, a backing mapping and two service responses.
The initializer reads the arena at +0x30, requests two 16 KiB pages, clears
the resolved range and advances the arena independently of the returned VA.
It publishes all three descriptor words and the first log record. Feature
bits can add the DIT message before the device-tree range and bootargs
publishers. The C formatter covers these fixed messages. Unicorn executes
the original formatter, zeroing routine and atomics. Service entries
`215fc` and `21620` remain explicit boundaries.

`start_check.py` compares 13 cases, including counter wrap, distinct arena
and log addresses, duplicate publication, range errors and service failure.
It compares every byte of log storage, descriptor fields, counters, the
diagnostic argument or normal return boundary and page request addresses.
Cold input uses the 299,284-byte j717ap file. The earlier logger tests below
still exercise their own preinitialized inputs.

`../vm_bootstrap/monitor_log_handoff_check.py` instead starts from each
saved SPTM phase at `sptm-entry-slot-tables/regions`. The read-only catalog
consumes the DEBG writes and 11 region rows directly. It checks both image
identities against the AP catalog and reads the BootKC magic. TXM instructions
and data come from the actor's loader backing with its saved RAM overlays.
Both relocated executions retire 6,790 instructions and emit two messages.
The source BootArgs object provides a 311,296-byte DT reservation with
3,664 known bytes. This test supplies only the range to the TXM call frame
and leaves the DT unmapped. Any attempt to read its contents stops execution.
The entry frame and external memory services still separate the two CPUs'
execution. The physical SPTM checkpoint and AP projection remain independent.

From the repository root in the analysis WSL environment, use

```sh
python -B research/vm_bootstrap/monitor_image_catalog_check.py
python -B research/txm_log/start_check.py
python -B research/vm_bootstrap/monitor_log_handoff_check.py
```

`build.py` adds 1189 target instructions: the complete logger
`1cd24..1ce98`, formatter `23b30..24060`, formatting helpers and wrappers
`241cc..248e0`, bounded string/fill/copy dependencies, and two upstream
instructions `207e8..207f0`. The format dispatch table remains target data.
All formatting and byte copies execute target words. There is no host printf
or injected logger return.

## Observed state

| State | Use |
|---|---|
| u64 `10440` / `10448` | log backing base / size |
| u32 `5c364` | slot allocation counter, updated by LDADD at `1cd64` |
| u32 `5c368` | successful log publication counter, updated by LDADDL at `1cdf8` |
| `base + ((old_allocation & 255) << 7)` | selected 128-byte slot |

The logger validates the entire slot against backing bounds, formats
`TXM [Log]: `, formats the actual caller text into the remaining space, then
publishes the completion counter. Failed slot validation retains the earlier
allocation counter change and leaves the publication counter unchanged.

`serial_log.py` implements just these two u32 atomics. The builder routes
their original word, PC, address and register addend through the existing
architecture callback. The hook validates the instruction binding, holds the
same bus lock across read/write, wraps at 32 bits, and returns the **old** value
for the target W register. LDADDL records release publication after prior bus
writes have returned. The backing contract is explicitly
`serial-synchronous`; ordinary operations also use that lock. This model
contains no asynchronous device traffic or cross-domain propagation claim.

The log backing, counters and identity stack PAC are explicit inputs.
Their actual boot initialization remains open.

## New cases

`runs/txm-log/checks.json` contains four new executions:

- Constructor entry reads DT and writes device type, then produces two real
  log messages; it reaches restore predicate `18470`.
- DT publisher initializes context and ready byte, logs, returns to actual
  caller `207e8`, and naturally calls bootargs publisher `18438`. Both globals
  are produced in one Frame/Bus; next PC is `207f0`, before perCPU setup.
- Allocation and publication counters `ffffffff` wrap to zero. The old
  allocation value selects slot 255 and target formatting writes its text.
- A 64-byte backing limit reaches the target error wrapper `20cec`. The
  allocation counter increments, the publication counter stays unchanged,
  and slot bytes retain their initial value.

The connected publisher case uses an explicit handoff object and caller's
X19 value. It starts at DT publisher entry with the actual caller return
address; the earlier upstream bootstrap has not been executed.

## Restore predicate and next constructor state

`../txm_constructor/restore_build.py` adds another 117 target instructions:
complete `18470..1862c` restore predicate and its six-word whitespace helper.
It reuses target string functions from the existing constructor map.

One new case in `runs/txm-restore/checks.json` executes the constructor with
an explicit iPad DT, `amfi-only-platform-code=1`, and an empty bootargs string.
Target code selects and copies the 64-byte iPad policy from `10ad8`, sets its
byte 4 and global `1042b` to 1, publishes pointers `10590→10550` and
`105a0→10470`, and formats both device and platform-policy logs. Execution
stops at the first **PACIA**, PC `1b378`, target X16=`B+1b1c8`, modifier
X17=`a51f`, before the signed pointer store. The actual key/result remains an
external architecture input. Later UDID/DER constructor work still awaits it.

## Run

Use the established WSL analysis Python; `P` is the external artifact root.
The existing constructor and context maps are required.

```sh
python research/txm_log/build.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --output runs/txm-log/map
python research/txm_log/check.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --context-map runs/txm-context/map \
  --constructor-map runs/txm-constructor/map --directory runs/txm-log
python research/txm_constructor/restore_build.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --output runs/txm-restore/map
python research/txm_constructor/restore_check.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --context-map runs/txm-context/map \
  --constructor-map runs/txm-constructor/map --log-map runs/txm-log/map \
  --directory runs/txm-restore
```
