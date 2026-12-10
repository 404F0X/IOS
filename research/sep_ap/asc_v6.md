# Native T8132 ASCWrapV6 register-write leaf

`Q/sep-asc-v6/checks.json`: **PASS**, 52 bound 21G93 A64 words and
26 newly executed instructions across four finite inputs. Native/raw
comparison covers all GPR/SIMD/flags/SP/PC, complete RAM and ordered access
beats. Independent C covers persistent RAM and ordered accesses, with
the same missing-service/memory requests. The write leaf returns normally;
lock/unlock/workloop paths stop at their actual first external dependency.

The class is the target `AppleASCWrapV6SEP`, vtable `K+7b1b4b8`.
`asc_v6_target.py` reads the actual format8 entries, including authentication
key, addrdiv and diversity. The source and native map are generated from
`P/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.

| Slot | Actual target | Meaning and first dependency |
|---|---|---|
| +638 | K+884abf8 | Complete 7-word inbox128 store leaf |
| +5f0 | K+884b3e4 | Interrupt-state change and spin-lock acquisition; stops at real 815ab30(0) |
| +5f8 | K+884b428 | Spin unlock, then interrupt-state restore; stops at real 81568cc(lock) |
| +618 | K+884eb14 | `object+f0` workloop's authenticated virtual+b0 tailcall; stops reading the missing workloop vptr at884eb1c |

The writer's complete linear original-word path is in `target.asm` and
`source.json/functions`. Its actual order is:

```text
884abf8 BTI C
884abfc LDP X8,X9,[X1]        message low64, then high64
884ac00 LDR X10,[X0,#100]     mapped virtual register base
884ac04 MOV W11,#8800
884ac08 ADD X10,X10,X11
884ac0c STP X8,X9,[X10]       register base+8800, then base+8808
884ac10 RET
```

There is no separate doorbell, CTRL update, status polling or barrier in
this leaf. The target CPU operations specify the two data words and their
addresses. This experiment's finite memory backend records two ordered
64-bit beats; hardware FIFO acceptance, queue transition and commit-side
effects require an actual device model or hardware input. A later software
mailbox composition can supply those effects explicitly.

The register-base member is **object+100**, not a hardcoded PA. The actual
inherited initialization block calls the mapped-memory object's virtual
`+78` (`884ce04`), then stores that returned virtual address into
`object+100` at `884ce08`. The preceding provider call requests memory-map
index0. This is static producer evidence; native mapping/IOService start
has not been executed by this leaf case. Archived DT first resource
PA3aa600000/size88000 and second PA3aa050000/size60000 remain resource
descriptions. The finite leaf ABI supplies virtual base500000, object410000
and message420000 explicitly. The packet words are test input bytes, not
values recovered from live registers.

Static native status wrappers independently bind inbox CTRL8110:
`+680→884ac14` queries bit0 and `+688→884ac5c` queries bit17 through virtual
`+640`. The +668 wrapper reads outbox CTRL8114 and extracts bit17 after an
error-report helper. The +630 outbox read and +640 register-read leaves are
implemented by the separate `mailbox_receive*` owner and are not included
in this 52-word implementation. These target offsets agree with the pinned
m1n1 register layout; no offsets were inferred from that community source.

`+5f0` reads the lock at object+d0, calls815ab30(false), saves the returned
prior interrupt state, calls8156844(lock), then stores that prior state in
object+d8. `+5f8` reads the same lock and saved state, calls81568cc(lock),
authenticates its saved return address, then tailcalls815ab30(saved state).
The actual815ab30 body accesses DAIF and changes interrupt masking;
8156844 accesses TPIDR_EL1/preemption and acquires the lock atomically.
These dependencies have no invented successful callback result in the new
cases. The independent software IB key is used only for the entered
functions' PACIBSP return identity.

Reusable interfaces:

* `asc_v6.State`: `send.State` strict byte storage plus explicit external
  service provider. `load(address,width,pc)` and `store(address,width,value,pc)`
  can be overridden by the caller's register-window backend. Missing bytes
  raise `send.NeedInput`; default storage does not emulate a hardware FIFO.
* `send.load_abi(P).Frame`: for WRITE128 set PC=K+884abf8, X0=object,
  X1=message, LR=explicit return marker and preserve the caller's other state.
  `abi.Native(send.Bus(state), architecture, frame, Q/sep-asc-v6/map/map.so)`
  executes to that explicit marker or a strict dependency.
* `asc_v6.readable(state, entry, object, arg1, Q/sep-asc-v6/asc_v6.so)`
  invokes the independent C semantics. `State.external_provider` owns
  service side effects/results; absent results remain strict requests.

The local map uses the recovered generic lift's separate element accesses
for GPR LDP instead of R77's combined16B callback. STP already uses separate
element stores. The shared translator/old controllers are unchanged.
An initial overlapping read-leaf probe exposed the combined callback
grouping; ownership was then narrowed to the four slots above. Its two
small temporary read-only checkpoints were removed before delivery.

Reproduce only this new case, from R with the existing WSL venv:

```sh
python research/sep_ap/asc_v6_check.py --q "$Q"
```

Outputs contain `source.json`, original `target.asm`, generated native map,
readable C library, four compressed finite-input checkpoints and
`checks.json`. Existing send/receive/transport/community suites are not run.
