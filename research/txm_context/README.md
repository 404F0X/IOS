# TXM context caller and embedded DER

The target caller `fffffff0170260ac..26194` now runs on the same Frame/Bus as the existing R173 parser and R174 evaluator. It produces the parser context on its real stack, copies that context to the second call's stack arguments, reloads the success sentinel from target memory after each call, and maps the result to the original status code.

The new code has 197 target instructions: the complete 58-instruction caller, its two library veneers, the complete local `memcmp`/`memchr` bodies, and the three-instruction DER-length wrapper at `2c1b0`. The existing R173/R174 maps are reused as external artifacts. Native libraries and generated code stay under `runs/txm-context/`.

| Boundary | Actual ABI / effect |
|---|---|
| `260ac` entry | X0=owner, X1=64-byte output, X2=DER begin, X3=DER length |
| Before parameter validation | Clear 24-byte stack context and all 64 output bytes |
| `26124 → 50c70` | X0=owner, X1=stack context, X2=begin, X3=begin+length |
| `26128..26138` | Reload `[5c228]` and compare parser result |
| `2613c..26158 → 50f2c` | Copy all three context qwords to SP; X0=owner, X1=SP, X2=output |
| `50f2c → 4e3b8` | Existing parser/evaluator join, including the actual seventh source slot |
| `2615c..2616c` | Reload sentinel; result `0x40` on equality, `0x60140` otherwise |

Other target entry errors include null DER `0x12c40`, zero length `0x22c40`, pointer addition overflow `0x32140`, null owner `0x40240`, and parser failure `0x50140`. Missing writable output remains a memory fault at the actual store, before those status returns.

## Actual embedded input

The constructor call at `1b3d0` supplies the target's embedded DER `c6c4..c7ef`, length `0x12b` (299 bytes). The preceding target instructions load the owner from the constructor object, form its output address, and generate this span. The local experiment uses owner `10470` and output `10620`, the addresses used by the existing constructor reconstruction; the full constructor has not run in this case.

The first new case executes that embedded input from `260ac`, through validation, parser and evaluator, and back to the caller's original return PC. It returns **`0x40`**, restores SP, and produces these seven qwords plus an eighth zero qword:

```text
owner=fffffff017010470, 0, 0, a000000000000010,
mode=101, begin=fffffff01700c6cb, end=fffffff01700c7ef, 0
```

All file-backed constants, owner bytes, library literal tables and DER bytes come from the target payload. The Bus retains guest writes over those bytes and rejects writes outside explicitly writable target segments or the supplied stack. Raw file pointers have not been automatically relocated or authenticated. The stack and identity PACIBSP/RETAB fixture are explicit experiment inputs. The output and status describe local TXM execution; SPTM entry/exit, runtime owner initialization and boot authentication remain separate work.

The second case supplies a null DER pointer: the actual caller clears all 64 output bytes and returns `0x12c40` without entering the parser. Both cases passed; prior parser/evaluator cases were reused. The first execution exposed missing library calls rather than a modelled parser success; those target bodies were implemented, including the required REV/UXTB and byte-vector DUP/SUB translations.

## Run

Use the existing research WSL venv with Capstone and cc:

```sh
P=../../research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
$PY -B research/txm_context/discover.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --output runs/txm-context
$PY -B research/txm_context/build.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --output runs/txm-context/map
$PY -B research/txm_context/check.py --payload "$P/firmware/txm.iphoneos.release.im4p.payload" --artifact-root "$P" --directory runs/txm-context
```

`discovery.json` records direct call sites and the constructor input instructions. `map/source-receipt.json` binds the emitted words to this target UUID; `map/build.json` records the successful 197-instruction build with no unsupported instructions. `checks.json` retains the complete final Frame, all memory accesses, source provenance and map handoffs. The per-map instruction and overall handoff limits are researcher bounds.

## Readable C implementation

`context.c` and `context.h` reconstruct the caller as normal C control flow. They expose a 24-byte `txm_der_context` and explicit memory/parser/materializer services. The implementation clears the output before checking arguments, rejects unsigned pointer overflow, copies the parser's three-qword context, reloads the target sentinel after each call, and returns the original 32-bit status. Output clearing uses four ordered 16-byte transfers, preserving earlier writes when a later transfer faults.

This C function projects output bytes, call protocol and status. The instruction adapter supplies CPU registers, stack and PAC behavior. Its memory callbacks retain preceding effects on failure, and all service pointers are caller-supplied valid host interfaces; guest addresses remain integers.

`model_check.py` compiles this readable C with warnings treated as errors and compares it against the original target caller. Each side executes the already implemented target-word parser/evaluator, isolating the independently written caller logic. It compares all 64 output bytes, returned status and ordered callee arguments. The partial-write case compares its surviving output prefix and exact fault PC/address.

Eight new differential cases passed: embedded policy, null DER, zero length, unsigned span overflow, null owner, changed sentinel after the first call, changed sentinel after the second call, and a fault on the second output-zeroing transfer. Sentinel changes are explicit controlled test inputs. These checks validate the new readable caller; parser/evaluator internals retain their existing evidence.

```sh
$PY -B research/txm_context/model_check.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --map-directory runs/txm-context/map \
  --output runs/txm-context-readable
```

The new compilation result and differential results are saved in `runs/txm-context-readable/build.json` and `checks.json`. Prior target maps and unaffected checks are reused.
