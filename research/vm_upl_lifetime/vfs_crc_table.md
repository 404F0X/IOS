# Filename CRC table producer

The 21G93 `nchinit` function is `818D3C4..818D62C`. The independently
executed interior starts at actual `818D464 MOV X8,0`, initializes the two
name-cache queue heads, loads four index lanes from the KC's `700ED80`, and
executes the SIMD CRC loop. `818D528 STR Q4,[X9,X8]` writes four entries per
iteration. The loop ends before `818D53C`, where the hash-table sizing stage
begins. Public source is XNU10063.141.1 `bsd/vfs/vfs_cache.c:2990..3015,3034`.

`vfs_crc_table_reference(bus,input,result,out)` accepts a full state containing
`x[31],sp,pc,nzcv,q[64]`; NZCV is four bits. The entry PC is818D464. All KC
constants and writable memory come through the caller's mapper_bus. The
result stops at818D53C with `reached_boundary=1`; this is an interior boundary.

The new input uses the KC's original zero-filled `crc32tab@ABEC3D8` (1024B)
and queue heads `AB82970..AB82990` (32B), plus the immutable SIMD seed
`[0,1,2,3]`. No hardware or allocator input is needed for this component.

`Q/sptm-boot-region-transition-live/vfs-crc-table/checks.json` records PASS:
2448 new original words,64 SIMD iterations,256 produced entries,134 ordered
access beats of at most8 bytes. The original/C complete GPR/SIMD/SP/PC/NZCV
and all1072 declared bytes match. The original16B seed read is normalized
to two8B beats; both sides preserve their raw accesses in their own outputs.
All256 entries also independently match the scalar eight-step polynomial
formula with `0x04C11DB7`. Every raw table write matches the same scalar byte
sequence, including its original order.

Consumers can read `target.json.gz` and `C.json.gz`: each contains its own
`accesses` and `blocks`. The table block starts at `FFFFFE000ABEC3D8`; the
other two blocks retain queue-head and source-seed provenance. The original
target was saved before C execution. This is a new normal initialization
component ABI; prior file-lifecycle and boot scopes were not executed.

Run only this scope with the existing WSL venv:

```sh
python -B research/vm_upl_lifetime/vfs_crc_table_check.py
```
