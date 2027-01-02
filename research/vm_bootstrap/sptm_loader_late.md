# Fixed-source late loader, 2163..2252

`Q/sptm-loader-late/checks.json` is `PASS_SPTM_LOADER_LATE`: eight new
original-source scopes match the independent late data algorithm and existing
independent C oslog/BootArgs components. Comparison includes all 236 recorded
late property/node/context/service/publication events, the complete retained
ADT and private BootArgs wire images, allocation state, ordered raw memory
effects and 262144 bytes of recipient output per case (2097152 bytes total).
Two controls publish 736-byte revision-2 BootArgs at `0x300907c000`; only after
that write retires is `top_of_kernel_data=0x3009080000` returned.

The pinned source is m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd`,
`proxyclient/m1n1/hv/__init__.py`. The baseline compiles its unchanged
`HV.load_macos_sptm` AST statements 2163..2252 and calls the actual original
`_remove_oslog` (1804..1821) and `_write_boot_args` (1823..1837). All eight
`source-original.json` files were saved before running the independent late
implementation. The baseline's ASN.1 dependency is scope-local `asn1==3.1.0`
under `Q/sptm-loader-late/python-deps`; the available pinned source does not
pin that Python package version.

## Order and retained failure state

The implemented order follows the source:

1. 2163..2168 publish slide, TXM/BootKC entry and zero virtual placeholders.
2. 2170..2182, when CL4 exists, create the Exclave map from the actual entry
   order, publish CL4 placeholders, request 192 entropy bytes, enable the
   product field and copy the private command line to Exclave miscellaneous.
3. 2184..2205 form SPTM-rm from its four actual source lengths; mode 1 requests
   the real VirtualAMCC constructor and then tracer services. Select entry,
   ADT base and BootArgs offset from this recipient's committed memory-map.
4. 2207..2240 create hibernation, request two 48-byte keys, default lp-sip0,
   and decode LPOL only if manifest-properties lacks love.
5. 2242 run oslog removal; 2250 mode 1 appends its source command-line flags.
   The source's 2251 `strip()` return is discarded. At 2252 call the actual
   BootArgs writer, whose five layout fields precede its 1835 write.

| Raw software control | Actual result |
| --- | --- |
| Entropy inventory absent | 2180, first 192-byte request pending; prior CL4 fields retained |
| Entropy present, love and LPOL property absent | 2215 `AttributeError: lpol`; keys/lp-sip0 retained |
| Existing love | oslog then 2252/1835 BootArgs publication, top `0x3009080000` |
| Explicit DER IM4M with MANB/MANP/love | raw LPOL read, love write, same publication/top |
| Explicit LPOL magic BAD! | 2221 assertion; preceding fields/keys retained |
| OS_LOG names present, ranges missing | 1814 error after names change; no BootArgs call |
| Explicit BootArgs backing rejects write | 1835 error; five private fields and attempted 736 bytes retained, no published top |
| Mode 1, explicitly zero-size SPRR pool | 2198 unknown VirtualAMCC constructor; no BootArgs call/top |

The mode-2 original predecessors reuse the unchanged saved tail source result
at `Q/sptm-loader-tail/software-complete-allocation-tail/source-original.json`.
The exact tail raw input is compared with that scope's saved input. The new
runner starts its own A5 recipient and recomputes the entire tail algorithm;
it never receives the original's completed memory, tree or BootArgs.

The mode-1 input is a new zero-pool tail scope, saved separately as
`new-zero-pool-source-tail.json`. Its explicit service domain accepts only
zero-length unmap/tracer/pool requests. Both its original and independent
tail run produce their own allocation/zero/map effects. No old source,
guest or C check was rerun; one new tail input and eight new late inputs
were executed. Guest instruction count is zero for this source-level bridge.

## Reusable interface

`sptm_loader_late.run_late(c, allocation_result, *, read, write, random_bytes,
oslog, bootargs, amcc=None)` requires a complete allocation-stage result from
the same recipient. `c.tail_input` supplies the unchanged source21 prefix and
explicit tail runtime inventory; `raw_tree` and `bootargs_raw` are complete
caller raw bytes, and `mode`/`cl4_present` are explicit function ABI inputs.
No published late fields are installed into the input tree. The implementation
populates its private map from its own allocation producer.

`random_bytes(index,length)` supplies declared raw entropy. `read(PA,n)` and
`write(PA,bytes)` use recipient backing. An optional `amcc(effects,ranges)`
must be a source constructor/service; missing construction stops at 2198.
If it returns registers, `c['tracer_callback']` is the explicit tracer service.
There is no default hardware/AMCC success domain.

`oslog(effects)` and `bootargs(effects,top)` are component callbacks. The
checker exports `components()` using the existing C libraries
`sptm-adt-oslog-source/build/adt_oslog_source.so` and
`sptm-bootargs-source/build/bootargs_source.so`, consuming only the new
runner's live tree/private object. A rejected ctypes write is captured and
raised after the C call, preserving its actual attempted bytes and private
field updates. The returned dictionary contains exact pending source line,
events, retained raw tree/private BootArgs, publication attempts and retired
publications. Top is set after a successful actual write, with matching
allocation/late modes required.

`sptm_loader_late_check.fixture(tail_input=None)` constructs the explicit
resolved raw software tree/private BootArgs. `predecessor(c,out,which)`
supports original-only saved-parent recovery versus independent recomputation;
`execute(c,out,which,services=None)` retains full partial state. These helpers
do not execute old tests on import.

The independent LPOL parser implements definite-length constructed ASN.1,
the scalar/string/octet types needed by these controls, and the actual nested
IM4M object reduction. Indefinite-length ASN.1 remains an explicit dependency.
The tested LPOL and entropy bytes are synthetic software inputs; native LPOL,
runtime entropy and nonempty emulation hardware services remain missing.
The original source21 prefix still stops at its native RTBuddySeg inventory.

## Evidence and command

All results are in the Q junction backed by
`G:/Hackergame/research/apple-research-results-20261212/sptm-loader-late`:
`experiment.json`, `inputs.json`, per-case `source-original.json`,
`Python-C-v1/*.json`, source snapshots and both `checks.json` files.

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_loader_late_check.py --reference-name Python-C-v1
```

These are source-derived software BootArgs instances. Final ADT build and
publication at `HV.start:2327..2330` remain downstream; every result marks
`final_DT_published=false` and `native_boot_admission=false`.
