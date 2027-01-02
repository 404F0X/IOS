# Real outer receiver on the cold resource Bus

Experiment hypothesis, written before execution: the actual3d2a0 caller passes
tag0x5072676d, count20, third argument100 to50e08/62acc. The real940b4 allocator
returns0xc8a8 bytes;50e24 invokes85650 to produce the receiver and class/region
fields consumed by the formerly unbound8570c continuation.

Input is the accepted ane-method-heap checkpoint. Its saved8570c X19=0x113 is an
inherited callsite sentinel; this experiment retains that Frame and invokes the
actual upstream caller with a new software stack. No preconstructed receiver is
supplied. Allocation uses the actual method heap, with no new allocation-return
service. The method heap's software region, LAB guard, RTKit thread and ancestor
finite bootstrap services keep their declared provenance.

A missing5096d8 first-use guard is retained as a native Frame before a separate
cold S_ZEROFILL admission. Existing class/resource inventories are never reset.
Missing configuration/registry inputs stay strict. Target code and all RAM/write
effects for new stages are compared with Unicorn; the independent C allocator
model receives only the new0xc8a8 request and the accepted free block state.

Artifacts: Q/ane-factory-receiver/experiment.json, source.json, checks.json,
checkpoint.json and per-stage full Frame/RAM/ordered accesses/PC traces.

## Executed result

4,293 new original instructions pass full GPR/SIMD/SP/PC/NZCV, complete own RAM
and ordered-write comparison with Unicorn. The C high-end allocator model
matches the real0xc8a8 request returning **0x78173690** (allocation block0xc8b0).
The target actual constructor supplies vptr0xd83e0, tag0x5072676d at+40,
count100 at+10, actual class1 at+18 and class2 at+20. The original85714 store
executes with this legitimate receiver. Newclass1 is stride144/count20 with
3,024 cleared bytes at0x78172ab8; newclass2 is stride16/count25 with416 cleared
bytes at0x78172910. Both class mutexes are released. Newregions2..6 carry
counts20,0,25,0,0; receiver+38 receives region6. Independent C queue-pop code
matches all new ring bytes and returned identities: two mutexes and five
semaphores, leaving1,017 and2,021 available. Priorclass0, regions0/1 and the
existing callback-registry globals retain their bytes.

The base allocates its0x1f0-byte inner object and enters the real constructor
chain **8597c →2b064 →22f70 →323c4 →32e04 →bc60**. The native stop is
**PCbc64, LDRB of50858c**, with the full Frame/RAM in
native-object-registry-boundary.json.gz and checkpoint.json. The guard's actual
writer isbc78. A zero first-use value makes32e50..5c clear508728/730/738/740,
whose existing target-produced callback/lock state is present on this Bus.
The missing native registry initialization history is the next dependency.
The partial receiver's+8 inner pointer awaits85768; the outer constructor and
singleton508878 publication remain pending.

`restore_checkpoint(payload, artifact_root, directory)` returns
`saved,bus,arch,frame,engine` at this exact native boundary. The independent
original-unbound-outer-caller.json.gz retains the parent's8570c/X19=113 Frame.
The restore-only check passes with2,304,281 RAM bytes and zero guest execution.
The base constructor's real return boundary is50e4c; the complete factory's
return to the native3d2a0 caller is3d2b4.
`python -B research/ane_ap_notify/factory_receiver.py` reads accepted parent and
cached completed new stages; it does not replay the parent guest chain.
