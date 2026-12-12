# Registered channel event callback and its actual base-class boundary

The input is `ane-channel-start-return/checkpoint.json.gz`, after the genuine start method returned. Read-only ABI preparation follows this Bus's active ISR registration: manager `2000684720`, source70, slot `2000683138`, record `2000683228`, callback `12458`, context `2000679710`. Only that registered callback/context is invoked, on the existing CPU/stack bank. This is an explicit software function call; native IRQ delivery has not been supplied.

## Executed result

The callback first calls `channel.vptr[28]` at `12478`. The current object's actual vptr, produced by its real `11840` base constructor, is `D4460`. Its slot `D4488` contains **A0B00**, which passes the literal `CXXPureVirt` (`CDA15`) to the non-returning `9F270` path. Thus this existing base object cannot dispatch an IRQ event as a concrete channel. The event producers below are not reached on this input.

The original unbacked-slot Frame at `12474` is retained in `actual-registered-callback-missing-slot.json.gz`. The next scope admits exactly8 cold-file bytes from the same image's `__DATA,__const`, fileoff `D8488`, nreloc0, value A0B00. The admission records the existing UUID and verifies no Bus overlay writer exists for those bytes. It adds a file-backed readable range, not a new RAM object or a runtime vptr replacement. `actual-registered-callback-pure-virtual.json.gz` resumes the same Frame and reaches `9F270` without executing its termination body.

**14 new retired original instructions** across the two scopes passed complete Unicorn CPU/SIMD/RAM/fault checks. One independent C execution passed **10 ordered data beats, all6,418,096 RAM bytes, complete GPR/SP/PC/NZCV Frame, architecture and Device state**. The C scope combines the original prefix with the actual continuation and uses the declared file range. The preserved four-field missing-read receipt commits no data access; its strict fault remains checked in the first raw scope. No CPU, hardware, counter, semaphore or IRQ value is added, and no virtual method succeeds by service.

API: `runtime_channel_event_reference(bus, frame, worker_result)`. It implements the executed `12458` prologue/virtual dispatch and the actual A0B00 termination prefix. A different virtual target retains its exact callee boundary. It does not claim the remaining callback body has executed.

Outputs are under `../../ane-channel-event/`: `callback-ABI.json`, `slot-file-admission.json`, both `actual-*.json.gz`, `combined-scope.json.gz`, `checkpoint.json.gz`, `original-checks.json`, `checks.json` and the retained C result.

## Concrete producer needed next

The real derived constructor is **6BE0→6AAC**, code-only `6AAC..6B78`. The original caller allocates a fresh **A8-byte** object at `6F34/6F38→940B4`, then calls `6BE0` at **6F7C**, return **6F80**. Its eight arguments are:

| Register | Original caller source |
|---|---|
| X0 | actual new940B4 object |
| X1 | actual32C7C formatted-name result (6F58/6F60) |
| X2 | saved parent at caller SP+20 (X21) |
| W3 | priority at caller SP+2C (6F5C) |
| W4 | variant at caller SP+3C (6F68) |
| X5 | actual group/tag X26 (6F70) |
| X6 | constructed32-byte declaration table at caller SP+40 (6F74) |
| X7 | sign-extended actual declaration count W19 (6F78) |

After real `11840` returns, `6AE8` writes the tag at+A0, `6AF8` publishes the **D40E8** derived vptr, and `6AFC→11BA4` installs callback6B78/context. Each table row is processed by `6B0C..6B24→11BAC→3C058` before `6B54→11D3C` and `6B5C→12408` start/enable it. Table layout is `{name:Q, mode:I, padding:I, buffer:Q, length:I, padding:I}`. The caller writes the buffer from descriptor+50 at6F08/6F0C and length from descriptor+48 at6F10/6F14.

The derived vtable has slot28=`6CB8` and slot30=`6C68`, not A0B00. `6CB8..6CD8` loads the actual controller at `5085E0`, tag at object+A0, and tail-calls that controller's slot30. `6C68..6CB8` is the actual IRQ/accounting enable method. Existing `mmu_runtime_channel_objects.c` contains the real constructor/row algorithms; existing initialized/connected branches contain the table producer code. Only their code can be reused here.

This Bus's base row has no configured buffer/declaration, and its main handshake still awaits the AP at88F4. A concrete new derived object needs its real declaration table, positive row count, shared buffer/length and controller inputs. Moving another branch's table or changing this live object's vptr would bypass those producers. Those missing caller resources are the next input boundary.

## Event publication sites

The registered IRQ callback's real publication logic is `12494..12514`: for each configured nonzero buffer at row+30 it invokes a row handler (`row+50`, context+58), or posts its actual `row+48` semaphore at124D4; when indicated it posts `channel+78` at12514. These require the concrete virtual pre-handler and real configured rows. Public row-handler registration `12280..12370` writes row+38/+40/+48/+50/+58 and marks row+2C, checking the existing buffer with3C1F4. No publication site or ready token is fabricated in this component.

```
python -B research/ane_ap_notify/mmu_runtime_channel_event_check.py --targets-only
python -B research/ane_ap_notify/mmu_runtime_channel_event_check.py --oracle-only
python -B research/ane_ap_notify/mmu_runtime_channel_event_check.py --compare-only
```
