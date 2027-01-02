# UPL multiple-page loop through actual return

`abort_pages.c` extends the existing postallocator composition's genuine `8100048` next-page boundary. It takes its registers from the C context/setup/page results, advances the actual aligned offset, and executes subsequent setup, real page lookup and page policy on the same Bus. Final outstanding work retains the real `811097C` dependency; an actually returned call can proceed to collapse/unlock/cleanup.

`abort_page_setup.c` adds the actual `8100048` entry. This entry preserves the established work count and aligned bounds; it does not reset X26 or repeat object locking. The existing first-page entries retain their algorithm. Each subsequent page comes through `vm_page_lookup`, including real hint-neighbor decompression and hint publication.

Three new original executions retired **1,403 instructions**. Independent C matched complete nonprivate RAM, ordered accesses, architecture events and return state on its first run:

| New input | Result |
|---|---|
| Two explicit lite-UPL pages | Two genuine lookups, both overwrite/busy states cleared, bitmap consumed, cleanup returns0 |
| Three explicit lite-UPL pages | Three genuine lookups, final hint identifies the third page, cleanup returns0 |
| Missing second page storage | First page stays processed; second lookup faults at `810B148`, preserving locks and bitmap changes |

The object, resident count, page links and bitmap are explicit coherent software function inputs, not a native page inventory. Context/thread saves, object/UPL locking, per-page updates, activity decrement and cleanup are executed by the actual algorithms. Successful allocation/VM/free stubs and cross-Bus RAM transfers remain0. The original native boot/zone gaps are unchanged.

`../../upl-abort-pages/` retains the initial inputs, original target records, first C outputs, return-boundary receipts and `checks.json`. All previously passed inputs and original prefixes outside these distinct new inputs were executed0 times.

```
python -B research/vm_upl_lifetime/abort_pages_check.py
```
