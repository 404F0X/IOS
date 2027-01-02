# Same-Bus RealChannelTableTarget handshake prefix

Target: h16_ane_fw_leto_j7x, current M4 iPadOS17.6.1 reset Bus, caller7D5C.

`runtime_channel_handshake_reference` executes the original caller7D5C/807C,
3C03C callback registration,568C private output helper and72F4 GPIO argument
publication. It invokes the separate original GPIO8938/88D8 implementation
through `mapper_bus`; Device bytes never come from RAM. The seven writes use
indices0,1,2,3,4,5,7. GPIO0 receives helper length8, GPIO1 gets10440, GPIO3 gets
the current config+160, and GPIO4 receives the caller's oldX22 low byte saved
at809C before X22 is replaced at80B8/80C0.

Callback stores preserve the four original STP instruction order, publishing
7B24/7B28,5940/4B81B0,0/61D0,6234/58DC into50BE48..50BE80.
568C produces10440 and length8 using its original MOV/MOVK/STR semantics; it
does not read or construct a host handshake_info object at10440.

The first poll at7450 compares GPIO7 with F7FBDFF9. Reads consume only finite
explicit Device inputs. The implementation stops at original7478 if a future
supplied read equals the magic; post-poll host descriptor parsing is the next
implementation boundary. The current target has no Device read value and
reaches strict GPIO88F4. Caller alternatives7DD4 and the diagnostic path retain
original-address strict boundaries.

The checker starts from the first target initial RAM/Frame/architecture and
Device port. Later unpatched cold vtable slots are admitted at their saved
faulting read PC; a later output sink is installed only at its exact original
write PC/address/width and exhausted port state. Private stack is C-local,
with complete nonstack RAM, ordered Normal/Device accesses, bank/events/inputs/
domain, Device transactions and strict stop compared. Native reports missing
writes as error1; C retains status2 and comparison maps by the failed access
operation. The checker caches its single C execution before comparisons.

The first and only new whole C execution passed:
`../../ane-mmu-runtime-channel-handshake/C/checks.json` and `C-target.json.gz`.
Scope7D5C to88F4,43 ordered nonstack reads/15 writes,6,348,464 bytes of complete
nonstack RAM, all architecture/domain/inputs and Device transactions match.
Two8-byte cold vtable admissions occur at73B0/D41E0 and745C/D41D8; the sole
seven-write output-sink admission occurs at8954, moving Device position63 to70.
The15 writes comprise8 callback fields and7 Device outputs. GPIO values by
index0,1,2,3,4,5,7 are8,10440,100,F00000,0,100090,08042006 respectively (hex).
The original four stages retire212 instructions and fetch216 (each includes
its final non-retired faulting instruction). C performs no guest/Unicorn run.
Its sole strict result is read88F4/VA50188003C/width4; no Device read value is
available and the host handshake descriptor has not yet been consumed.

## Separate post-ready consumer ABI

`runtime_channel_host_reference` adds a separate `channel_host_result` embedding
the unchanged prefix result. Existing prefix API/result/cache bytes are retained.
New input/output artifacts live only in `../../ane-mmu-runtime-channel-host/`.
Entry7478 accepts a new explicit register/stack ABI. Entry7508 can accept an
already-mapped interior X0; that second entry has not been separately executed.
The main same-reset Bus remains at88F4 with no ready magic or host address input.

The7478 implementation reads GPIO1 andGPIO0 through the existing GPIO leaf,
combines the high/low address exactly (GPIO1==10440 suppresses the high word),
then calls the original map method selected from global508718. Target method
3B73C consumes its own +60/+68/+70 cached-range fields to calculate the mapped
address. No mapping address or successful return is supplied by a callback.
The original3B860 cached-range unmap also executes actual range/offset checks.
Non-cached map stops at3B7A8's real2BF7C call; non-cached unmap retains its
actual diagnostic/95974 boundary. No allocation success is supplied.

Host field consumption at7508 onward:

| Header offset | Original effect |
| --- | --- |
| +00 | 94A8 publishes the value to50AE38 after the required validation |
| +08 | IPC descriptor, checked nonzero at7588; later passed to2C920 |
| +10/+18 | Two64-bit caller outputs at7520/7524, subsequently checked nonzero |
| +20/+28 | Two64-bit extra-region outputs at7534/7554; +28 must cover incomingX22 |
| +30 | 32-bit count output at7558 |
| +38/+40 | Optional map-and-zero address and length; +40 low32 stored to caller |
| +48 | Low32 stored to the second auxiliary caller output |
| +50 | Bounded by the saved10440 helper value for the later IPC mapping length |
| +58/+60 | Optional cached-heap registration address/size through2C868 |
| +68/+6C | Count and32-bit array; copy count=min(caller capacity,header count) |

Copy code preserves the original overlap decision and its scalar remainder,
4-word loop and32-byte SIMD load/store grouping. A null destination writes zero
to the caller count pointer. GPIO6 progress values1 through6 execute real leaf
stores in the independent software cases. The mapped header is unmapped by
3B860 before optional regions and IPC initialization are attempted.

Seven retained new raw-word targets total1537 retired instructions. All seven
independent C calls passed on their first C execution: null destination,
9-word capacity-clamped vector copy,5-word overlapping scalar copy, null IPC,
insufficient extra length, missing header+60 read at7530, and missing third
output write at7534. Valid consumers reach the actual2C964 BL34A70 resource
acquisition. Complete declared nonstack RAM, ordered accesses, finite Device
ledger, strict read/write and pending call arguments/returnPC match. Results:
`../../ane-mmu-runtime-channel-host/checks.json`; individual `*-target.json.gz`
were saved before any `*-C.json.gz`. A first raw target harness attempt required
an unimplemented-callee scratch fetch page; it failed before any C execution.

The independent input uses a declared cached-range mapper and two finite GPIO
software samples. It imports no main-Bus or AP-writer RAM. Current AP writer
layout information is a cross-reference, not input from a working dual-end
composition. Optional +38 handling preserves the real935B4 call boundary;
+58 registration is statically restored through2C868's field updates but its
slow map dependency remains strict.2C920 is restored through its real resource
pool34A70 or mutex9BAA8 call; remaining IPC allocation/mapping,5700 and6CD8
initialization and final native caller publication remain unexecuted.
