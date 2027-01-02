# Same-recipient descriptor commit

`sptm_boot_layout_commit.c` reconstructs the active88770 caller at89028..89094.
It consumes the actual reserve output registers and private frame, iterates
the existing40B descriptors, skips flags bit4, and passes assigned VA, PA,
page count, attribute16 and option0 to the real8810C table-commit state API.
The leaf lookup, metadata-selected PTE,87A74 conversion,8C08C metadata and
parent refcount are the existing structured implementations on that Bus.

The new scope begins from the source-BootKC-rs workspace chain's saved
291912-word original checkpoint. It executes381 additional original words
to88208 DMB,292293 total. The same C execution independently produces its
workspace, metadata, pools, roots and reserves before entering this caller.
It imports no original target RAM, Frame, intermediate registers or keys.

`Q/sptm-layout-commit/C-v1/checks.json` records
`PASS_LAYOUT_COMMIT_STRICT_DMB`:643954 ordered accesses,902312 bytes of
mutable physical overlays and4872 real PAuth instructions agree. The first
descriptor requests two pages. Both actual leaf PTE and parent-reference
updates precede the unknown DMB. Complete private-stack RAM, VA/PA paths,
standard PAuth keys, known GPR/SP/NZCV and exact strict state match. The
outer88770 frame remains active and its result mask is7FF80001.

The saved original target precedes the C run. Passed original ancestors
execute zero additional words. The same source-workspace function-ABI join
remains explicit; actual main continuity and native hardware admission are
separate outstanding inputs. The default action11 policy stops before DMB,
without completing a hardware barrier.

The checker exports `context`, `original`, `build`,
`continuation(c,lib)`, `reference`, `composed` and `compare`. It wraps only
architecture action11; all other operations use the same live recipient
Bus, including actual PAuth. Evidence is saved under the G-backed
`Q/sptm-layout-commit` junction. Run with:

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_layout_commit_check.py
```
