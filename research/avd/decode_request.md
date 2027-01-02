# AVD DECODE request ingress and generic command implementation

`decode_request.py` restores `Q/avd-command-packet/checkpoint.json` and runs a
new, explicit software DECODE request on that exact memory Bus. The previous
324/182/36/reset/IRQ inputs are not executed again. The result is **268 new
target instructions, PASS**, with the independent C implementation matching
the complete72B request,20B software descriptor, whole8e0 communication object,
80B generic command and transport arguments. Target results precede C checks;
`restore(kernel, checkpoint)` restores Frame/RAM/native Frames without target
execution. Per-stage caching reuses the exact incoming loads and code words.

## What actually produces the request

The target's external-argument case `8968a90` receives a pointer in X21.
`8968a9c..8968ab0` copies **all72 bytes** with Q/Q/X loads/stores to SP+60.
This copy is an actual request producer; the original values are caller input.
The native caller later dispatches request.opcode+24 through `8975078` and
`897510c ->89755dc`; DECODE arguments are loaded at `897572c..8975740`.

|request field|Target consumer and meaning|
|---|---|
|+0,8B|opaque caller/session identity; preserved by72B copy|
|+8,u32|`8975738` tag; `8975604` also indexes the driver's session array|
|+10,8B|`8975730` descriptor pointer; `8975744` later replaces it with returned host|
|+18,u32|W2 argument at `8975734`; generic callee does not consume its value|
|+1c,u32|W3 slot argument, indexes busy/tag and88B host records|
|+20,u32|`8975680` validation/context parameter; requires the native wrapper path|
|+24,u32|request dispatch opcode; explicit software DECODE input is1|
|+28,u8|`897573c` flag; any nonzero value sets command header bit9|
|other bytes through+47|preserved72B caller representation; explicitly zero in this software input|

Descriptor fields consumed by the generic producer are **u32+4 codec mode**
and **u32+10 opaque command word3** (`895ec80/7c`). They are explicit inputs
to `construct_request`, not recovered native frame metadata. The standalone
ABI accepts every request parameter and establishes a20B caller-owned software
descriptor. A device bitstream/native descriptor allocation is still required
to obtain corresponding native values.

The actual `895ebe0` free-slot function executes first on the restored object.
It selects free slot0, reads its existing zero host/policy, writes busy=1 and
tag42 at `895ec2c/34`, and produces its output fields. The slot/tag are never
prefilled to bypass the callee check. Its indexed load is handled by the new
strict executor. The first saved unsupported-index Frame was resumed after
adding that addressing support; its already executed prefix was not replayed.

## Actual execution and exact stops

|stage|new retired|result|
|---|---:|---|
|real slot acquisition895ebe0|19|slot0/tag42/busy1, host0/policy0 from existing allocation history|
|complete caller request copy|6|72B actual stores at7a4060|
|full caller89755dc prefix|8|strict89755fc, missing wrapper520248|
|independent original argument-load component|0|strict897572c, missing wrapper520008|
|generic DECODE895ec4c|77|80B stack command produced; strict diagnostic counterac86c50|
|finite observer return + real enqueue|92|copies80B to actual slot1; strict895ef74, logging global7b54a60|
|finite logging return + real error/producer epilogues|19|real kick reports0xe00002c0 because inner object+5b0 is0; producer returns its existing host0|
|independent actual transport89da288|47|reads new header and enters provider8919414; strict891941c, missing590010 mapped-base|

New packet is **580630**, header **00420601**, word1=0, word3=12345678;
the rest of the generic80B prefix is zero. Its last16B retain the parent's
explicit fresh Z_ZERO allocation history. This is the complete generic slot,
before codec-specific formatting. The old consumer is still paused on slot0;
the transport call here is an explicitly separate method ABI for the newly
produced slot1. It does not advance that old consumer or establish native queue
completion. No mapped address, hardware write or codec frame/IOVA is produced.

The retained constructor stopped before `89d91d4`, which would publish the
real modulus4 after frame allocation. The inherited modulus is the prior
explicit allocation zero; the target executes UDIV-by-zero=0, making its next
counter1. C follows that exact behavior. This branch completes a generic
function with the known current object state; whole communication construction
and native initialization remain pending.

The two diagnostic-return ABIs are explicit services. The first resumes the
observer's actual unwind at895e828, preserving the native counter stop. The
second resumes895ef88 after a finite logging return, executes the actual
not-ready error and both epilogues, and preserves the missing log-global Frame.
Neither ABI publishes a missing global or fabricates a successful inner-object
kick. These additional service assumptions are recorded in `input_abi`.

## Upstream sources and next dependencies

Pinned [eiln/avd](https://github.com/eiln/avd/blob/e8dfcb70dcef9fbf6cc4f11443647d9d49c3d270/avd_emu.py)
defines command size96, DECODE opcode1, H264 mode1, and the header recipe at
lines194..195. Its original constants and `bitrepr32` are executed for this new
header. J293 `set_params_h264` embeds different SRAM addresses/frame offsets;
it cannot generate the missing T8132 caller descriptor or native IOVA.

Wrapper+248 has a concrete target producer: constructor8974cc8 stores its
caller-supplied X1 at **8974cfc**, and X2 at+250. The native driver's session
array+ a0 and session+305c are the next full-caller dependencies after that
publication; this branch does not provide that unknown driver/context. The
wrapper+8 communication publication, native request validation, complete
constructor/host-frame backing, codec formatter and native mapped-base remain
the continuation boundaries. `target-bindings.json` includes the exact caller,
ingress, descriptor reads, constructor store and modulus writer windows.

Saved artifacts: `Q/avd-decode-request/{checkpoint,checks,experiment}.json`,
stage Frames/accesses, `request.bin`, `descriptor.bin`, `packet.bin`, original
source receipt and independent C library. `decode_request_discover.py` records
only the target's static call/writer bindings; it executes no target code.

CLI (all values are caller-owned software inputs):

```text
python -B research/avd/decode_request.py --kernel <21G93 KC> --results-root <Q>
 --output <Q/avd-decode-request> --tag 0x42 --parameter 0x123 --context 0x456
 --flag 1 --codec 1 --word3 0x12345678 --client 0xdec0de01
```
