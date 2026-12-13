# Source BootKC-rs workspace to layout reserve

`sptm_layout_source_workspace_check.py` joins the real `73878..73914`
workspace producer to the existing layout/allocator/inventory/reserve C on
one live reader, MMU domain and physical backing per execution. The join to
`88770` is an explicit software function ABI, with raw x0..x30/SP/NZCV/Q and
return boundary. Memory is continuous across the join. The original and C
each produce their own workspace, metadata, pools, tables and PAuth keys.

The original loader's source21 `BootKC-rs` pair is
`PA 0x30058F4000, length 0x3C000`. An encoded raw memory-map node and wrapper
are the workspace internal-block ABI inputs. Its actual required-property
query and zero execute. The producer writes `59250=FFFFFE00158F8000` and
`59218=FFFFFE0015930000` at `738CC` and `738D8`. The fourteen pages after the
first BootKC-rs page are the pool1 range consumed by layout. No raw block
declares either output field. The source BootKC-rs bytes remain file-backed
until the workspace's real clear writes them.

The raw descriptor declaration precedes workspace execution. Descriptor2 is
derived from this same pair: kind2, PA `30058F4000`, fifteen pages, flags41,
assigned VA raw A5. The other raw descriptor declarations and full-RAM ABI
remain explicit software inputs. Layout arguments are
`(FFFFFE0010000000,3000000000,3002180000,10000000)`; metadata backing is
`40000` bytes. This replaces the earlier unrelated raw workspace range in
the unmapped `10100000` VA interval. The previous missing-map case remains
in its separate result directory.

## Reuse API

* `fixture()` returns the complete unexecuted raw input.
* `bind(c)` binds actual firmware words and returns `(words, decoded, receipt)`.
* `abi(c,stage='workspace')` returns the raw workspace ABI; `stage='layout'`
  returns the explicit layout dispatch ABI.
* `prepare(out)` / `context(out)` return `(c, stages, parent)`. They retain the
  raw input/source receipt and prove the saved ancestor's CPU/words/reads;
  no ancestor guest executes again.
* `original(c,parent,out,resume=None)` caches the workspace target first,
  performs the function ABI join and continues only the new original suffix.
* `reference(c,stages,out,continuation=None,libs=None)` independently rebuilds
  the raw ancestor and all producers. `build(out)` supplies optional prebuilt
  libraries. `composed(result)` selects the final reserve snapshot.
* After the reserve snapshot, an optional continuation receives the same
  live context, with `reserve_result` and `reserve_state`. It can call the
  commit producer without a second declaration or reconstruction of memory.

All new output is under the G-backed junction
`Q/sptm-layout-source-workspace`. `workspace-target.json.gz` contains the
first 15876 actual words through `73914`. The saved indexed-LDRB adapter
failure at `88CF8` is retained; its 33301 retired words are resumed from its
own before Frame and reader. The correction only decodes the real x20
index for the VA/PA annotation of that unretired instruction.

Run in WSL:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_layout_source_workspace_check.py
```

The checker compares cumulative ordered VA/PA accesses, actual PAC/RETAB and
DC ZVA events, the complete applicable physical overlays including private
stacks, strict stop, defined GPR/SP/NZCV and preserved SIMD. It also checks
that each workspace output has exactly its real producer write.

## Result

`Q/sptm-layout-source-workspace/checks.json` and `C-v1/checks.json` report
`PASS_SOURCE_WORKSPACE_LAYOUT`: 291912 new original words, 643795 ordered
accesses, 902312 applicable physical bytes, 4859 true PAuth events and 7932
DC ZVA events. Stop is `FFFFFE001870D028` (`89028`), strict is empty, and
the final known GPR mask is `7FF80001`. The saved 32234-word ancestor uses
CPU/word/read proof; zero old guest words execute again. The retained
33301-word adapter-failure prefix resumes without replay.

Pool1's actual starting page index is `163E` and its committed usage is one
page, PA `30058F8000`, within the fourteen producer-owned pages. Root and
second-root publication are PA `30086A8000` and `30086AC000`. Reserve
completes 2084 real calls: 36 descriptor page visits and 2048 protected
pages. Both bounds have exactly one original writer, at the workspace PCs.

Original `target.json.gz` was saved before independent `C-v1/C.json.gz`.
`C-v1/difference.json` retains the full final known state and comparison;
the exact runner and compiled C/header snapshots are retained alongside the
results. The function ABI chain is ready for the real commit continuation
at `89028`; the actual-main caller connection remains a separate task.
