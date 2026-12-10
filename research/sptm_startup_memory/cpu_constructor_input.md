CPU input for SPTMArgs
======================

The actual CPU+e38 writer is `89e18 STR X0,[X8,#e38]` in the already
implemented `89d5c..89ed4` CPU initializer. Its complete source chain is:

1. `88770` calls `87334(2,10,2)` at `88de8`, then `88df0` publishes the
   returned ten-page physical arena to `59268`; `88dfc` publishes its last
   page to `59270`. These writes belong to the accepted boot-layout case.
2. Actual caller `896b8 MOV W0,0;896bc BL89d5c` selects CPU index zero.
   `89d78..89d98` calculate `CPU=B+9c030+index*e40` and require CPU+1 zero.
3. `89da8/89dac` form `physical=*59268+(index<<14)`. `89dbc` chooses the
   published-region lookup when flags bit8 is set; `89dc4..89e08` translate
   through `a5a58/a5a60`. The alternate linear branch is `89ebc..89ed4`;
   unmatched active-region translation calls actual `8d558`.
4. `89e18` stores that VA at CPU+e38. `75e18/75e20` select the CPU through
   explicit current-world GXF register inputs (or TPIDR_EL2 at `7610c`).
   Actual `75e3c` reads CPU+e38 and `75e50` publishes it as SPTMArgs+0.

The new case reuses the shared-export checkpoint's same88770 RAM. The arena
is its actually allocated PA `800184000`; region translation produces
`CPU+e38=fffffff027144000` at actual CPU `fffffff02709c030`. No arena, region,
CPU field or loader property is written by the host. Selected CPU0 / mode1
remain an explicit LAB architectural binding, rather than device observations.

The CPU routine next reaches `89e4c MRS X9,MPIDR_EL1`; its projection has no
value, so it stops there. e38 and earlier CPU fields have already been produced.
The case then explicitly stages the actual `75e14` consumer while preserving
the live producer frame beneath its stack. The consumer reads that same e38,
publishes Args+0, and reaches `75efc ->72858`. The existing template has no
required TXM-ro property, so actual `728ec ->94a44 ->947d4` is the next resource
boundary. Neither suspended CPU initializer nor constructor has returned.

`cpu_constructor_input.py` composes the existing CPU initializer architecture
and complete210-word constructor with the existing allocation/DT domain;
their original words are reused rather than exported again. The independent
C implements the produced CPU data and constructor prefix through its required
property service, propagating memory failures.

Result: `runs/sptm-cpu-constructor-input/20261210T093507.860421Z/checks.json`.
The two new stages execute58+1188 original instructions. Each agrees on full
Frame, complete RAM and ordered memory bytes; C agrees on complete persistent
RAM outside the precisely recorded real stack-store intervals. The initial
runner expected the wrong diagnostic reason string; the saved successful raw
phases were reused for C completion with `--compare-recorded`, without another
target execution. Final Frame/RAM are `continued.json` / `continued.ram.bin`;
the separate producer stop is in `cpu-producer-checkpoint.json` and its RAM.

The next required values are MPIDR_EL1 and the actual runtime TXM-ro property.
Existing CL4-entry/CL4-rx/CL4-virt arithmetic belongs to other bootstrap fields;
it does not produce CPU+e38. Later BootKC-ro/BootKC-le and the constructor timer
remain the established downstream boundaries. No loader-runtime property writer
is claimed by this CPU case.

The saved producer's remaining normal path now has a separate
[CPU constructor tail implementation](cpu_constructor_tail.md): an explicit
MPIDR sample permits the real atomic publication, stack restore and RETAB
to896c0. The earlier producer/consumer stages remain saved and are not replayed.
