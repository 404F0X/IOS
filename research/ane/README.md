# Target H16 ANE

`ane_inspect.py` obtains only the manifest-selected ZIP member and parses its IM4P and ARM64 Mach-O structures. It requires the existing Apple research directory containing the target ZIP inventory. Its output directory holds the container, payload and JSON inspection.

```powershell
python research/ane/ane_inspect.py --project <artifacts> --output runs/ane --download
```

Target observations: H16 `anef` payload, 4,980,736 bytes; UUID `ccdf9835-1b7b-3e14-b2f9-a57ed24f0167`; ARM64 MH_PRELOAD; no symbol entries; UNIXTHREAD PC/SP both zero. The file-backed code at VA 0 begins with a branch to `0x204`. RTKit string: `2419.140.12.release`.

`ipc_buffer_validation.py` reconstructs the six actual instructions at VA `0x19224..0x1923c`, bound to their words and target assertion text. It loads a first index from command+0x10 and hands off to an assertion for unsigned values >=4. It then loads `bufNbr` from command+0x18 and hands off to its assertion for unsigned values >=9. Accepted buffer counts are 0..8. This count belongs to this IPC message fragment; it is distinct from a host runtime's 127 outstanding-request limit.

The caller supplies all registers and memory. The model preserves read order, W-register zero extension, NZCV, branch destinations and a partial state when the second read fails. Full IPC dispatch, assertion routines and later command-state logic are outside this fragment.

```powershell
python research/ane/check_ipc.py --payload <runs/ane/payload.bin> --output runs/ane-ipc/checks.json
```

The check binds six source words and the buffer-count assertion in the actual target. Its inputs are synthetic; five range/ordering cases and one missing-memory case exercise the software fragment.
