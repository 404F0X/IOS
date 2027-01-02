# SPTM leaf-commit ordering in an explicit software domain

`sptm_boot_barriers.py` supplies the two previously unresolved action11 events
at `88208 DMB ISH` (`D5033BBF`) and `8820C ISB` (`D5033FDF`) when the caller
explicitly declares `PROFILE`: one PE, serialized Normal RAM, synchronous
program-order writes, no device/DMA/asynchronous observer, immutable bound code
in an unchanged software instruction-address context. The default domain
continues to report an unknown action before retiring the barrier.

DMB establishes the ordering boundary over this execution's committed public
accesses. ISB advances its local fetch-context epoch. Each event records the
8-byte public access/write counts and order/fetch epochs. Neither event changes
TTBR, SCTLR, a TLB, a PAC bank or a device, and neither promises architectural
translation of an instruction through a newly installed PTE. Other barrier
sites/words remain unknown. Native hardware state is a separate input.

The check reuses the old commit prefix's 193 retired instructions by checking
every ordered read while replaying its own witnessed writes. It resumes the
saved fault-before Frame at `88208` and executes **10 new original words**:
the two barriers and actual epilogue/RETAB. The prefix's unknown barrier was
not retired. Its public counters are derived anew from that prefix. Independent
C starts at the original `8810C` input and recomputes the leaf/refcount before
evaluating its own barriers. Both return to `120000`, matching all 35 public
accesses, 323599 applicable RAM bytes and both ordering/epoch events.

Evidence: `Q/sptm-boot-barriers/{input,tail-input,tail-target,target}.json.gz`,
`prefix-read-proof.json`, `C/checks.json`. The initial observer failure is saved:
resumed X30 held a helper return; the enclosing epilogue restored another return
address from its actual stack. Mapping the explicit `stop_pc` observation page
fixed the fetch observer without changing data or instruction inputs.

Run in the existing WSL venv:

```sh
python -u -B research/vm_bootstrap/sptm_boot_barriers_check.py
```

The software phase flag at `8909C` is independent of architectural MMU state.
Original target words at `8938C/893A4` read/write `TTBR0_EL1`, `893B8` writes
`TTBR1_EL1`, and `893C0` performs `TLBI VMALLE1`. Those instructions are outside
this leaf-commit implementation.
