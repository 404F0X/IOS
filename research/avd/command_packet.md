# AVD complete command-slot allocation lifecycle

The old `receiver500000/packet600000` strict helper Frame is retained. The real
sender gets inline packet memory from `this+5d0+slot*60`; its generic producer
copies80B, while the sender requests24 words. Existing182/36-instruction packet
and provider cases are reused as knowledge and are not rerun.

This new function branch uses communication object580000, provider590000 and
an explicit new ABORT tag. Target wrapper `899f3ac..b4` selects typed declaration
`7b5cb10`, `site.CAvdApCommCatnip`, size8e0. Allocator wrapper85eccdc selects4
or8004; both require Z_ZERO. The native flag read stop is preserved. The new
complete object starts from a declared fresh full-zero allocation-return ABI;
the old object and unknown native flags/zone/stats are untouched.

The real communication constructor runs through its base and derived vptr
stores, stopping at another typed allocation for7b5d950. Its pending Frame
remains saved. An independent real ABORT method builds its80B stack command,
stopping in a diagnostic observer at the missing native counterac86c50.
A finite diagnostic-return ABI executes the observer's real register/stack
unwind, then the actual896cbcc no-op return and original enqueue continuation.
It does not create a native counter. Real getter and memcpy write80B into the
new96B slot. The last16B retain their explicit zero-allocation history.

An independent sender caller component executes the real getter, sender and
24-word copy helper. Provider constructor8919120 executes on fresh writable
storage590000, stopping before the unknown native mapped-base argument at
891916c. Its vptr is produced by PACDA/STR. The exact helper then authenticates
and enters provider method8919414, with its real mapped-base read left strict.
No VA or hardware backing is supplied.

`command_packet.c` independently models the full8e0 object,96B packet and
helper argument/source postindex. Target stages are saved before C checks and
cached by actual input loads. `restore(kernel, checkpoint)` returns the exact
new Bus, Frame, code and preserved native Frames for continuation.

The native DECODE request fields at897572c..5740 and descriptor+4/+10 remain
missing. This branch supplies a new offline control request, not a recovered
device DECODE request or a completed native allocation/startup sequence.

Saved run: `Q/avd-command-packet/checks.json` PASS,324 new target instructions
in7 stages, new ABORT tag41. Full slot is `5805d0..58062f`; header00410002,
remaining92B zero.80B have actual constructor/copy writers;16B have explicit
fresh Z_ZERO allocation history. Full8e0 object and96B slot agree with C.
The actual24-word helper reads its first word, then the new provider method
strictly stops at `891941c`, missing `590010` mapped-base. No hardware write
has run. `restore()` reproduces the complete Frame/RAM/native Frames without
executing any target instruction. Old reset/IRQ/92/182/36 inputs were not rerun.

CLI: `python -B research/avd/command_packet.py --kernel <21G93 payload>
--results-root <Q> --output <Q/avd-command-packet> --session-tag 0x41`.
