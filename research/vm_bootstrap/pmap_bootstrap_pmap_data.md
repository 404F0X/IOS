# CPU6 pmap_data_bootstrap prefix — 21G93

The retained `pmap-entry` endpoint supplies each actor's CPU, SP `7E7DD0`,
typed origins, software PAuth bank and RAM. Entry `8141BE0` executes the actual
BL into `pmap_data_bootstrap@814CA24`, its prologue, the complete
`pmap_compute_pv_targets@814CC68` and the IO-range getter through its first
missing input. The original and independent typed C match for **5988 words,
921 ordered accesses, 459232 applicable RAM bytes (80 symbolic bytes),
25 PAuth actions**, stopping at `8727330` reading `K+7AD64D0/8B`.

Implementation is `pmap_bootstrap_pmap_data.inc`; public source guidance is
`xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c:276..385,1104..1138`.
The existing `pmap_boot_data.c` algorithm is adapted to the current `Context`
and real register/frame effects. The shared typed SecureDT service runs each
lookup/property call on the same bus and CPU and propagates its full state,
origins and counters. Only `8141BE0 => pmap_bootstrap_data` is required as an
external route. KC supplies the raw compiler storage, query names and defaults;
live overlapping bytes and symbolic tags take precedence for mutable storage.

The actual `/defaults` node lacks all three PV override properties. Defaults
remain `[10240, 1024, 1024]`. New publications are
`K+79D88C0=629` and `K+79D88C4=3B00`. The inherited 512MiB `mem_size` computes
32768 physical pages and 262144B PV-head allocation size. Args+68 stays zero.
`avail_start`, kernel_pmap and the pmap lock group retain their upstream values.

The stop retains SP `7E7D60`, FP `7E7DC0`, LR `K+814CA8C`, X0=0,
X1=`K+7A64C88`, X8=`K+7A64C80`, X9=`K+7AD6000`, X23=`20000000`,
X24=`8000`, X25=`3FFF`, X26=`40000`. The saved data-bootstrap frame carries
signed LR `FFA5FE0008141BE4`. To resume the failed LDR, use the target's
`strict_before_frame` and C's `state.cpu` separately. The target's post-fault
Unicorn frame can contain a clobbered LDR destination.

Both IO inputs are absent in this bus: pointer `K+7AD64D0/8B` and count
`K+7AD64D8/4B`. The missing bytes remain strict. Existing producer locations
are documented in `pmap_boot_data.md`: libsptm initialization copies Args+138
through `8726938`, then Args+140 through `8726944`. A continuation needs their
current upstream production; the prior independent IO/arena fixture supplies
no input to this scope. Carveouts, clearing and PTD-list initialization have
not executed here.

Results are under `Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/`
`linear/cpu-selection/pmap-data/`: `input.json.gz`, `step-target.json.gz`,
`C-v1/own-input.json.gz`, `C-v1/step-C.json.gz`, `C-v1/checks.json`,
`declarations.json` and source receipts. The target is cached; resumption
reuses both saved outputs. `native_boot_admission=false` and the inherited
component-domain provenance remains explicit.

Run from IOS in `Codex-AppleResearch`:

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/vm_bootstrap/pmap_bootstrap_pmap_data_check.py
```
