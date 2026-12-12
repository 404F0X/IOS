# UPL abort: setup after the actual object lock

`abort_page_setup.c` implements target `80FFFA8` / `80FFFEC` through the first page dependency or the no-pages tail. Its register carrier guarantees X19..X28 and explicitly defined arguments; this is an interior function ABI, not a full CPU emulator.

The implementation clears the real blocked-access bit, preserves the pending object-wakeup call, computes the 16-KiB-aligned range from the UPL offset and object's paging offset, extracts inline page-info, and handles the first lite-bitmap bit. It calls the actual page-lookup/free dependencies instead of supplying their results. Kernel-object DUMP reaches the original panic boundary.

Ten new explicit ABI cases retired 243 original instructions. Independent C passed complete nonprivate RAM, ordered accesses, defined register and pending-call comparisons on its first run. Cases cover empty/device ranges, unaligned zero-size range, blocked/waiter paths, kernel DUMP, ordinary/lite bitmap and shadow lookup. Results and inputs are in `../../upl-abort-page-setup/`.

`abort_context_cleanup.c` now calls this implementation after the genuine object lock on the same Bus. See [the connected implementation](abort_context_cleanup.md) for the complete postallocator path and its remaining dependencies.
