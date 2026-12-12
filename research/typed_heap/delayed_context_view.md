# Delayed-work context typed-view lifecycle

`K+7AD7D60` is `dw_ctx_zone`, a 64-byte `kalloc_type_view`, declared by
XNU 10063.141.1 `osfmk/vm/vm_pageout.c:5670` with `KT_PRIV_ACCT`.
The existing target BootKC inventory identifies the actual declaration as
`site.struct vm_page_delayed_work_ctx`, size `0x208` (520), flags `0x62`,
name `K+70569CC` and signature `K+70569F1`. The compiler's 16 leading zero
bytes are not a produced runtime zone or statistics pointer.

The new implementation directly links the existing public-source parser in
`sep_views.c`. API `delayed_context_view_ingest_reference(bus,count,ret,result)`
executes the fixed, no-slide one-view ingestion algorithm. Its inputs must
include this Bus's already-produced DLUT, count and writable scratch storage.
It reports exact missing reads/writes rather than substituting metadata.

The new experiment restores the previously passed pre-ingestion DLUT ancestor
`Q/sep-typed-views/dlut-real-stores.json.gz`, admits only the target declaration's
two actual 32-bit compiler fields, and calls the original `872EE28` parser.
This is an earlier typed-initialization **component function ABI**; it is a
different Bus from the paused UPL context-free caller. DLUT generation, full
BootKC collection and all prior typed/UPL cases are reused without execution.
Raw target is saved before the independent C comparison.

## Actual zone/statistics production order

Public `kalloc.c:1965..2008` and the existing target binding establish:

1. ZALLOC/THIRD startup record `K+AC6FE58` calls `kalloc_init@872D778`.
   Data and shared heaps and the real scratch VM allocation precede fixed-view
   collection. The complete BootKC collector has already stopped at
   `872E698` reading `KHEAP_DATA_BUFFERS.kh_zstart@7AD5E76` (2 bytes),
   before reaching this declaration; see `bootkc_views.md` and `data_heap_init.md`.
2. `kalloc_type_view_init_fixed` ingests, sorts and groups the complete set.
   The target parser writes processed flags at `872EF08`, the size-class index
   at `872EF28`, scratch entry at `872EF38` and count at `872EF44`.
3. `create_zones_fixed@872E034` selects budgets, then
   `create_zone_for_size@872DEB4` obtains permanent name storage and calls
   `zone_create_ext@808A2F8`. Only its real return supplies the zone argument
   to `kalloc_type_assign_zone_fixed@80269CC`.
4. **`8026A78` writes `view+0 = zone`.** Because this declaration uses private
   accounting, **`8026AE4` calls the real permanent-percpu allocator and
   `8026AE8` writes its result to `view+8`**. The shared-stats store `8026B0C`
   is not this declaration's private-accounting branch. Public implementation:
   `kalloc.c:545..615`; the complete original-word function is already bound
   in `Q/sep-typed-views/source.json`.

The real data-heap `kh_zstart` writer is the zone-creation callback's
`8026980`, reached after real `zone_create_ext`; its argument is not a constant
zone ID. The saved complete-collector ancestor still requires this earlier
heap/permanent-zone/VM stock. Its produced DLUT does not imply these other
startup operations completed. No real zone is available for an honest
`assign_zone_fixed` call in this ancestor, so the new execution ends after
complete declaration ingestion.

## Connection to the real delayed-work caller

`Q/upl-delayed-queue/UPL-real-queue-through-pressure-return-target.json.gz`
preserves the real `8100584 -> 808D6A0` typed-free call with this view address
and the caller's actual delayed-work context. `context_free.md` records its
strict `808D6B8` 8-byte read of `7AD7D60`. Allocation similarly consumes this
view through `kalloc_type_impl_internal@80275FC` (`vm_pageout.c:5695`).
The continuation belongs after real startup assignment on that **same** UPL
Bus, not after transplanting this component experiment's RAM. The complete
native connection remains blocked by the earlier heap/zone/VM production.

Run the one new input with:

```
python -B research/typed_heap/delayed_context_view_check.py --q <results-root>
```

Results and restoreable initial/target/checkpoint, original-word receipt and
independent C output are stored in `Q/delayed-context-view/`.

## Executed result

`checks.json`: **PASS**, one new declaration input, **73 original instructions**.
Raw Unicorn matches the complete Frame/SIMD/RAM and ordered persistent accesses;
the linked public-source C matches all persistent RAM and the exact 12 accesses
(8 reads, 4 writes). Actual writes produce flags `8062`, indexed size `0F000208`,
scratch entry `7AD7D60` and count 1. The parser returns naturally to `7FFF8900`.
Class index 15 selects a 576-byte element for the 520-byte context. Zone and
statistics bytes remain absent. The original UPL strict Frame and full-collector
strict Frame remain the exact connection boundaries listed above.
