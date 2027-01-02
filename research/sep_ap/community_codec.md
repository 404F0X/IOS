# Executable community SEP message codec

`community_codec.py` executes the original AsahiLinux/m1n1 message codec at commit
`1c6e5d8914628250709350418546f6bdc426f8cd`:

- the complete, unchanged `proxyclient/m1n1/utils.py`, including `Register64`;
- the unchanged `SEPMessage` class definition selected with Python AST from
  `proxyclient/m1n1/hw/sep.py:24–29`, compiled with its original source location.

Its five fields are EP[7:0], TAG[15:8], TYPE[23:16], PARAM[31:24], and DATA[63:32].
The adapter discovers these positions from the executed original class. It does
not implement a second bitfield codec. `ASCRegs`, `SEP`, shared-memory setup,
endpoint discovery, and hardware transports are outside this execution scope.
The available Mac boot driver is not an implemented M4 iPad boot interface.

## Source and dependency

The official pinned codeload archive was read with a 16 MiB compressed limit.
Only 123 Python-source/LICENSE files (1,234,446 bytes) were selected, beneath
`ARTIFACT_ROOT/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/`.
Archive members were checked for absolute/traversal/backslash paths and selected
non-regular files; selected files were written individually rather than using
archive extraction. Existing differing files were rejected. The archive was not
retained. `OUTPUT/acquisition.json` records its official URL, compressed size
1,026,713 bytes, SHA256
`6e1fc0a7783abff669d8ed2336d114479e70ecb09d961dd9b4950804e70a636f`,
and every selected file's size/hash. The executable adapter checks the pinned
`utils.py` and `sep.py` hashes before loading either source.

The existing WSL venv supplied `construct`; no packages were installed. The
exact installed version is recorded in `checks.json`. No package-level SEP or
ASC import is performed. The imported original utility module uses standard
Python and `construct`; no hardware object is instantiated.

## API

```python
from research.sep_ap.community_codec import CommunitySEPCodec

codec = CommunitySEPCodec(source_root)  # extracted m1n1-PIN directory
fields = codec.decode(unsigned_64_bit_message)
message = codec.encode(fields)
assert codec.roundtrip(message) == fields
OriginalSEPMessage = codec.message_type
```

`decode` requires an unsigned 64-bit integer; `encode` requires precisely the
original five field names and values in their descriptor-derived unsigned
ranges. Boolean values are rejected. These API checks are adapter policy:
upstream `Register.__setattr__` masks values to each field's width. The upstream
class itself remains unchanged. `codec.layout` exposes the discovered ranges.

## Saved-message integration result

One offline invocation produced `sep-community-codec/checks.json`: **PASS**.
It read the existing accepted send/receive JSON/GZ results and saved sparse RAM;
it imported none of their target execution/check modules.

- 16 saved send inputs decoded and re-encoded by the original class.
- Five actual packet stores from `K+0x951a360` decoded/re-encoded, including the
  target's endpoint rewrite/preserve rule; the paired reserved word was zero.
  Eleven other saved send paths had not produced a packet.
- 22 saved receive inputs decoded/re-encoded, including two explicitly labelled
  lookup-only fixture contexts. Full saved stack-message bytes and explicit
  endpoints matched. Nine target TYPE-byte loads, two actual queue packet
  stores, one debug call's low-word/DATA arguments, and three endpoint-log
  arguments matched the community fields. The state4 handler's message pointer
  also matched the saved stack message.
- In total, 43 original-class roundtrips and 27 separate synthetic range checks
  passed. Native-looking constants in the saved messages retain their original
  explicit LAB fixture provenance; this integration supplies no native packet.

Command (WSL, from the repository; substitute the three material roots):

```sh
/home/researcher/apple-research/.venv/bin/python -B \
  research/sep_ap/community_codec.py \
  --artifact-root "$P" --send-root "$Q/sep-ap-send" \
  --receive-root "$Q/sep-ap-receive" --output "$Q/sep-community-codec"
```

The output records zero target instructions and zero hardware operations. The
new check covers codec integration against the prior target results; target
AArch64/C cases are not rerun. SEP firmware execution, real endpoint discovery,
ASC transport, authenticated service bodies, and M4 shared-memory/boot contracts
remain separate work.
