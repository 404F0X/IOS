# Zone tunable fixup and SFI registration

This increment lifts 85 original target instructions and continues the same
Frame/Bus startup path. Public references use Apple XNU `xnu-10063.141.1`;
all control flow, accesses, arguments and calls use target 10063.142.1 words.

| Target span | Words | Public symbol |
| --- | ---: | --- |
| `87324fc..87325a4` | 42 | `zone_tunables_fixup` |
| `873090c..87309b8` | 43 | `sfi_class_register` |

## Public correspondence and fields

[kern/zalloc.c:9989–10014](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L9989-L10014)
registers `zone_tunables_fixup` in TUNABLES with MIDDLE rank. It clamps
`zone_map_jetsam_limit` to 95 when outside 1..100 and disables the exhaustion
timeout when `wdt=-1` is explicitly supplied without `zet`.
The defaults and field declarations are at
[527–528](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L527-L528)
and [5013–5030](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L5013-L5030).

| Target | Public field |
| --- | --- |
| `ab2e26c` u32 | `zone_map_jetsam_limit` |
| `79d3a90` i32 | `zone_exhausted_timeout` |

The target's CCMN at `873255c` performs conditional 32-bit addition or installs
the encoded fallback NZCV. The local lifter extension adds CCMN to the existing
conditional flag handling; it changes no shared translator files.
With the existing empty command line, the real parser at `870136c` is called
only for `wdt`, returns no match, and both globals retain 95 and 5000.
The compiled function also retains the real `zet` call and both global stores.

[kern/sfi.c:194–224](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/sfi.c#L194-L224)
defines `sfi_classes` and `sfi_class_register`. The target uses base `ab56280`,
stride 0x60 and class IDs below 17. It checks that the continuation is empty,
then performs these five writes in order:

| Offset in class state | Public field | Value |
| --- | --- | --- |
| `+0x24` u32 | `class_sfi_is_enabled` | 0 |
| `+0x28` u32 | `class_in_on_phase` | 1 |
| `+0x48` u64 | `continuation` | registration `+8` |
| `+0x50` u64 | `class_name` | registration `+0x10` |
| `+0x58` u64 | `class_ledger_name` | registration `+0x18` |

The case executes registrations at `ac15860`, `ac15880`, `ac158a0`, `ac158c0`
for class IDs 16, 1, 2, 3. It checks all 20 ordered class-state writes against
their actual source loads, including the authenticated continuation bytes.
The invalid-ID and duplicate-registration branches retain their real calls
to `872d078` as a boundary; no panic result is supplied by the host.

## Single continuation case

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
"$PY" -B research/xnu_tunable_tail/build.py --artifact-root "$P" --run-root runs/xnu-tunable-tail
timeout 90s "$PY" -B research/xnu_tunable_tail/check.py --artifact-root "$P" --run-root runs/xnu-tunable-tail
```

Run in the repository root under WSL `Codex-AppleResearch`, user `researcher`.
Existing generated maps through `runs/xnu-panic-init` are reused; their roots
have explicit CLI overrides. CPU limit is at most 60 seconds, memory 2GiB,
single output 64MiB and compiler timeout 45 seconds.
The earlier preparation prefix supplies the same explicitly empty command
line, absent DT, target-published thread/CPU/BootArgs, software PAC and clock.
There are no new fixture fields. Earlier checks are not executed.

The new case independently aligns all 85 original words with StrictImage,
checks the real `wdt` ABI and returns, and naturally completes 205 startup
entries in about 5.60 seconds. Outputs in `runs/xnu-tunable-tail/` include
`checks.json`, `source-receipt.json`, `discovery.asm` and `next-boundary.asm`.

The next unimplemented callback is `872d318..872d33c`, nine instructions,
with X0=0, LR=`8730cf4`, SP=`37fc0`, cursor=`ac70590`, phase=0.
Its source symbol remains unknown. Its first data dependency is the pointer
at `7ad54b0`, followed by an object byte at `pointer+0xc0`; a true byte would
publish u32=1 at `aba5da0`. The pointer's current runtime producer is unresolved,
so this callback is left at its real entry without adding an object fixture.
