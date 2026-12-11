# nameMatching reconstructed in the ANE AP PAC domain

`Q/ane-matching-unified/results.json` reports **922 new original A64
instructions**, independent C PASS, and actual return to `fffffe0008eb228c`.
This is a new profile input. The earlier922/169 results are not executed.

`unified_ap_profile()` executes the unchanged tiny profile functions from
`ane_sender/ap_pauth.py:23` and `initializer_registry_pool.py:30`, extracting
only their constant dependencies rather than importing their emulator runtime.
The complete public LAB profile, controls, origins and keys are recorded in
`abi.json`, `profile-construction-check.json` and `results.json`:

| Key | low64 | high64 |
|---|---|---|
| APIA | 1032547698badcfe | dcfe98ba54761032 |
| APIB | 0123456789abcdef | fedcba9876543210 |
| APDA | 0f1e2d3c4b5a6978 | 8796a5b4c3d2e1f0 |

Algorithm/version/VA are QARMA5/base/48; these are explicit software LAB inputs.
`registry_object.raw_target` now selects IB/DA signing keys from an optional
`state.pac_keys`. States without that attribute retain their original key
defaults. Authentication is performed by this component's explicitly selected
profile, including APIA method fixups and every actual AUTDA/BLRAA/BRAA/RETAB.

## Actual reconstruction and consumers

The Bus starts empty and aliases the exact mutable memory dict passed to the
API. No prior RAM, object, completed signature or successful result is loaded.
Only the saved config **architecture Frame** supplies the original caller.
Original constructor stores produce all three vptrs under the new APDA key:

| Fresh object | True vtable | Actual store PC |
|---|---|---|
| OSDictionary a00000 | 7a912d0 | 8589db4 |
| OSSymbol a10000: IONameMatch | 7a92ad0 | 85bfed0 |
| OSSymbol a20000: AppleT8132ANEHAL | 7a92ad0 | 85bfed0 |

`profile-construction-check.json` audits one actual target vptr store per
object. Each authenticates under ANE APDA and differs from the old domain's
computed signature. Initial factory PACIBSP also matches ANE APIB. No object
vptr patch or postconstruction re-sign service exists.

The actual key initializer publishes a10000 at aba2c60, writer861a308. The
complete original nameMatching returns dictionary a00000 containing
`IONameMatch -> a20000`. Actual getObject and authenticated string getter return
a20000 and a40000. Real same-value replacement retains/releases and reread pass.
Final dictionary count/capacity/increment/stamp are1/2/2/2; refs are dictionary1,
key10002 and value10001 (packed hex). The copied string remains17 bytes.

The original caller returns with SP=`6d017e80`, PC=`8eb228c`, and preserved
X19..X29. Its driver receiver remains an opaque preserved register; no driver
storage or vptr is supplied. The new callee stack range `[SP-1000,SP)` is an
explicit write admission; absent bytes are not prefilled for reads. The compact
ANE Frame omits FPCR/FPSR, supplied here as explicit zero arguments.

## Same-Bus factory API

```python
from matching_service_unified import (
    create_matching_dictionary, frame_from_ane, frame_to_ane,
)

caller = frame_from_ane(saved_factory_call_frame)
engine = create_matching_dictionary(
    kernel=kernel_path, results_root=q,
    output=q / 'new-matching-call',  # experiment.json must already exist
    memory=bus.bytes,               # this exact dict is mutated, never copied
    caller_frame=caller,
    caller_stack_ranges=[(caller['sp'] - 0x1000, caller['sp'])],
)
returned = frame_to_ane(engine.frame)
frame = load_frame(abi, {'frame': returned})
frame.error, frame.detail = 0, 0
# Resume the original caller at its saved X30 (8eb228c), on this same bus.
```

The factory executes before the caller's driver+388 publication. It adds its
fresh symbol/dictionary/storage bytes directly to the supplied Bus, and leaves
the existing driver/config fields untouched. No constructor is moved after
configuration. `engine.get_object()`, `engine.set_object(key,value)`,
`engine.validate_new_consumers()`, `engine.checkpoint()`, and
`engine.component['construct'/'drive'/'services']` expose the actual method and
finite service component. The target code is available as `engine.code`.

Fresh component preconditions: object ranges a00000/a10000/a20000/a30000/a40000
and private probe stack b00000..b10000 must be available; IONameMatch global is
unpublished. Existing target literal and method-fixup bytes must match the
target/profile bindings. Additional caller stack writes require explicit
admission. These are finite allocation/intern/metaclass services with retained
native Frames, not a native allocator or pool bootstrap.

`factory-return-to-config.json` saves full return Frame/RAM/profile;
`factory-return-frame-ane.json` is the compact load_frame form. Numbered JSONs
retain instruction/PAC events, full stage RAM and ordered accesses. Native
allocator/zone/intern/SMR/metaclass/policy stops remain preserved. They are the
next native dependencies; root owns the actual H11 receiver and setName path.

Run only this profile input:

```
python -B research/ane_ap_notify/matching_service_unified.py
```
