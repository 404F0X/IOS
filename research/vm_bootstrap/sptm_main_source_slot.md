# Loader slot in the BootArgs copy and the descriptor array

The old software tree assigned BootArgs to the final RAM page. The
loader had reserved a different page immediately below its kernel-data
top. The saved final table walk in
`sptm-main-source-commit/report-v2/page-inventory.json` identifies the
duplicate physical page in that run. The two executables below consume a
new publication from each implementation's own loader.

| Boundary | Original/C observation |
| --- | --- |
| Loader | r2 prefix 736 bytes at `0x300907C000`, 16 KiB reservation ending at `0x3009080000` |
| Analysis ADT | Memory-map pair at byte 1768, built from the loader address and size |
| Main copy | All 1,160 bytes read at the new slot, including the 424-byte software trailer |
| DT initialization | 245 copy words and 953 DT words, phase 3, return to `73698` |
| Runtime descriptor | `74A84` reads the new address and length from the ADT. BootArgs ends at the first AVAILABLE byte |
| Layout | `88A78`, 22 descriptors, 16,375 distinct physical pages, 7,136 AVAILABLE pages |

The BootArgs writer in the tree builder derives a second copy for a byte
comparison. Only the tree is written to the recipient. This preserves the
loader's command line, which differs from the earlier analysis writer at
offset `0x6C`. The 424 trailing bytes and the analysis tree are explicit
software inputs. This run selects X1 at the `73670` function boundary.
The physical X0 entry experiment has separate CPU endpoints.

The descriptor continuation replays 27,790 instruction fetches and
4,472 ordered reads up to the saved `74A6C` frame, executes 4,507 new
runtime words, then checks the following 10,462-word layout trace against
the changed recipient. The C implementation rebuilds its own state.
Eight producer comparisons pass, including the range loop. Final comparison
covers 2,385 accesses, 337 PAuth events and 339,122 bytes of mutable RAM.
These counts end before metadata initialization and leaf table construction
for the changed input.

Run `sptm_main_source_slot_check.py` then `sptm_main_slot_layout_check.py`
with the project's WSL Python. Results are under
`Q/sptm-main-source-slot/{C-v1,layout/C-v1}/checks.json`.
`layout/report-v2/descriptors.json` separates the reused prefix from the
4,507 new words in the original 32,297-word descriptor journal.
