# SPTM pmap data bootstrap — 21G93

`pmap_boot_data.c` implements the target `pmap_data_bootstrap@814CA24` body,
its DT override helper `814CC68`, IO-range getter `8727314`, real `avail_start`
carveouts, bzero, PTD free-list/lock initialization and the per-CPU path through
the actual SPTM CPU-id call boundary. Target bytes come from
`firmware/build-21G93/kernel/kernelcache.release.ipad16.payload`.

The public algorithm is Apple XNU `xnu-10063.141.1`,
`osfmk/arm64/sptm/pmap/pmap_data.c:276..385` (bootstrap),
`:1104..1138` (DT overrides), `:2083..2125` (per-CPU setup).
This is source guidance; addresses, constants, widths and ordered accesses are
bound to the actual21G93 binary. The older excluded pmap LAB supplies no CPU or
RAM to these cases.

## Interface and input ownership

The fixed `pmap_boot_data.h` interface is
`vm_pmap_boot_data_reference(bus, entry, x31, sp, return_pc, 7, invoke, opaque, result)`.
Entry `K+814CA24` has the source ABI `void(void)`. Profile7 declares the existing
single-PE software/PAuth-inactive CPU convention.

`pmap_boot_data_check.py` exports `Result`, `bind(k)`, `declare_inputs(k,c)` and
`abi(c, sp=..., return_pc=...)`. Link `pmap_boot_data.c`, `secure_dt.c` and
`arm_vm_handoff.c`. SecureDT queries and `libsptm_phystokv` execute directly
against this Bus; no successful allocator or SPTM services are installed.

`declare_inputs` adds immutable query strings, raw output storage and the actual
cold-zero PTD list/count declarations. It preserves existing raw-output bytes and
checks immutable/cold overlaps bytewise. The caller or earlier real producers
own `mem_size@AB9BFB0`, `avail_start@79D90E8`, published SecureDT state,
`libsptm` readiness/range rows/IO globals, current thread, CPU and topology.
The fixture labels its memory size, mappings and CPU records as explicit software
inputs; its arena starts as raw `CC`, not completed arrays.

Action8 carries the actual `MRS TPIDR_EL1` word `D538D088`. Action10 at
`7FC0C48` carries `X3` for `DC ZVA`. The Bus explicitly owns DCZID4/EL1
permission and the64-byte write transaction. Unknown architecture returns false
with result0; a failed write preflight may return false with result2, preserving
status2, aligned missing address and width64. No implicit Unicorn DCZID value is
admitted as native state. Private compiler stack frames are excluded from RAM
comparison; escaping temporary translation/query pointers are genuinely read
and written through Bus.

## Saved target and independent C result

Command, from the repository in `Codex-AppleResearch`:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_boot_data_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_boot_data_check.py
```

All targets were saved before compiling the independent C. Evidence is
`Q/pmap-boot-data/{experiment,source,checks}.json`, the target/C compressed files
and per-case `*-difference.json`. Five new scopes pass, with14,329 new target
words total. The changed-input tree initializer executes13 words once; its
ordered read proof is reused across the five pmap inputs.

| Explicit input | Target words | Exact boundary | Result |
| --- | ---: | --- | --- |
| software DT/memory, IO globals absent | 1,538 | `8727330` read `7AD64D0/8B` | strict match |
| software IO/range rows, raw arena absent | 1,727 | `7FC0C20` first arena write | strict match |
| raw arena, ZVA profile unknown | 1,737 | `7FC0C48`, word `D50B7423` | strict match |
| explicit DCZID4/EL1, current thread unknown | 4,584 | `814CC1C`, word `D538D088` | strict match |
| explicit software thread/CPU/topology | 4,730 | tail-B `87274D4 → A8C8CC4` | strict/pending match |

The last case compares45,280 ordered public accesses and73,072 applicable RAM
bytes, including702 actual ZVA operations. It produces:

- the three DT PV overrides128/64/32;
- `pp_attr_table=K+18001002`, `pv_head_table=K+18002008`;
- cleared allocation span and PTD root/free-list `K+18008000`, count629;
- initialized lock words0/17 and scratch PA range`300000C000..300005C000`;
- per-CPU SPTM operation/template PAs`3001000010/3001000610`.

These values are produced by the target and independently recomputed by C on
each recipient Bus. The software input arena supplies only backing bytes.

## Next real dependency

The native IO-range inputs are `7AD64D0/8B` and `7AD64D8/4B`; their real writer
belongs upstream of this component. After explicit software CPU input, the next
dependency is `sptm_cpu_id`: wrapper `87274C4` sets all of X16 to selector`0x13`
and tail-branches at `87274D4` to `A8C8CC4`, preserving LR`814ED40`.
The pending ABI defines X0=physical CPU id. No CPU-id response is synthesized.
The following SPTM-dependent tail is encoded but has not returned in these
cases. `libsptm_kvtophys` covers its actual linear24-byte-row branch; other
domains preserve the real `87269D8 → 8726880` native-walker dependency.

Upstream writer source was located read-only after these checks. Real arm_init
`814F824` forms `const_sptm_args+D0`; `814F828` calls
`libsptm_init@87268B0`. Its `872692C` loads library offsets60/68
(whole Args130/138), `8726938` publishes the second value to7AD64D0,
and `872693C/8726944` copy library offset70 (whole Args140) to7AD64D8.
Ready is published last by8726980. Existing algorithm/PC adapter sources are
`research/apfs_pageout/shared_metadata_readable.c:11` and
`research/vm_upl_lifetime/owned_page_lifecycle.c:43..74`.

The SPTM-side source is already implemented by
`research/sptm_startup_memory/shared_export.c:32..34`: target760BC reads
global59130;760C0 exports Args138. Target760C8 reads global59138;
760CC exports Args140. `sptm_boot_args/continuation.c:67..70` calls this
existing export. Its real IO-table producer is the DT validation/allocation
path:8A064 clears count,8A0CC increments accepted rows,8A0F4 calls87334,
8A150 publishes the translated table pointer. These are source/API reuse
points; the new software pmap Bus still requires a real producer path or a
separately declared input ABI. Its zero-filled raw Args are not native IO data.
