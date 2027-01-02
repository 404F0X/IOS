# 99D70 control dispatcher

Hypothesis before execution: the exact23-byte table at B4256 selects every
command path; the base96BA8 initializer updates receiver base/flag only after
its actual mapping callee succeeds, and later commands consume the current
receiver/Device state. Read samples are explicit independent observations.
No native reset register value or PA-to-VA mapping is inferred.

The C method implements range checking, the actual jump-table read, complete
96BA8 base algorithm, 99E60 application through the existing unchanged leaf,
readback, metadata-entry query, control RMW paths and exact return values.
Only9CD18 mapping remains an explicit invoke boundary. The known three-word
A51F4 method returns80000005 directly; it is not an allocator success service.
The leaf's entry-source witness reuses this invocation's already executed
99E64 field load, so it adds no duplicate callback read.

| Command | Target | Behavior |
|---|---|---|
|1|99DA8|96BA8 base init, apply on zero status|
|2,3,22|99E30|return0|
|4|99DC0|read+40, publish object+24/+20/+28|
|5|99DB0|apply current object fields|
|8|99DF0|copy metadata[argument2] to *argument3|
|20|99DF8|argument3=0: bit0 at+40; argument3 bit0=1: bit0 at+80; other nonzero: no access|
|21|99E18|replace+40 bits15:8 from argument2 low8|
|23|99E24|replace+40 bits19:16 from argument2 low4|
|6,7,9..19; outside1..23|99DE8|return80000003|

The standalone function ABI supplies fresh object/configuration and separate
stack, Device-read observations, optional explicit mapper-return values and
a raw metadata array for command8. The array is not a native constructed
IORegistry object or authenticated vtable. Lifecycle calls share the actual
object/Device state produced by earlier calls. Other base-init inputs open
new explicitly named branches. Missing mapper and missing Device reads save
strict target Frames. The native main-runtime99E68 Frame remains untouched.

Original target words and their B4256 table are read from the stated payload,
with current source.json bindings checked. Inputs are written before original
execution, all targets before C comparison, and C output before assertions.
`--cached` compares those saved targets after a checker/model correction.
The old70-instruction leaf cases and all parent runtime are not replayed.
C comparison covers return/status, every ordered nonstack read/write, invoke
arguments and complete receiver/metadata/output/Device-shadow RAM. Original
GPR/SIMD/SP/NZCV Frames and stack are retained in the target artifact; the C
algorithm does not emulate scratch registers or spill/restore stack traffic.

Result: `PASS_COMPLETE_ASC_CONTROL_DISPATCH`,35 new finite inputs and927
retired original instructions. Every command1..23 is covered, along with
out-of-range0/24/FFFFFFFF. All ordered semantic reads/writes/invoke arguments,
return/status and complete object/metadata/output/two Device-shadow pages
match C. The lifecycle first reads A5B79C3B into fields `20=9C,24=1,28=7`,
then modifies registers and applies these same produced fields. Command1
executes the real96BA8 already-initialized base path before applying.

Additional new branches preserve: strict9CD18 with no service; actual
80000005 return after an explicit mapper failure; a separate explicit mapper
alias return followed by real object base/flag stores and apply; null-base
flag publication followed by strict99E68/address40; and Device-input
exhaustion at99EA8 after three committed RMW writes. The35 original targets
were saved once before C, and no cached retry was needed. Old leaf70 inputs,
parent startup and main runtime execution remain zero.

Artifacts under `Q/ane-mmu-runtime-device-dispatch/`:
`experiment.json`, `original-targets.json.gz`, `C-observed.json.gz`,
`build.log`, `checks.json`, and compiled `dispatch.so`.
