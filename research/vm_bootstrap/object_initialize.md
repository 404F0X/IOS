# Real VM object initialization before page/UPL consumers

Target: T8132/17.6.1, original21G93 kernelcache words shared with21G101.
Public source reference: XNU10063.141.1 `osfmk/vm/vm_object.c:493..582`;
the target reports10063.142.1, so original target words determine layout.

`vm_object_initialize_reference` implements `_vm_object_allocate@80E7350`
and the actual static bootstrap tail `87356AC..8735748`. The tail starts
after zone creation; the object-zone allocator/front is still a dependency.
It initializes cached/reaper queues and kernel/compressor/retired/exclaves
objects, including their real copy strategy and kernel-only flag changes.

The initializer reads the exact232-byte compiler template at7014F70,
preserves its original nonsequential32-byte copy ordering, packs both memq
heads, initializes the UPL queue and rwlock from actual constants/attributes,
performs serialized real lock-group atomics and rounds size to16KiB.
Object storage is256B; bytesE8..FF are not template writes. Missing source
or destination bytes stop at the exact read/write PC with earlier effects.
Profile1 explicitly describes one serialized PE. Other atomic profiles
remain strict.

## Actual composed run

The input is the virgin `vm-page-lifecycle/input.json.gz`, before any
insertion or UPL result. Original read-only constants and explicit first-use
C declarations are admitted before the first call. Physical page records,
thread/hash/CPU backing and the postallocator UPL caller ABI remain the
earlier documented software inputs. Constructor writes produce the object
fields used below; completed output RAM from another Bus is never installed.

| Stage | Original words | Result |
|---|---:|---|
| Four static objects/queue bootstrap tail |348|Returns|
| Ordinary object initialization |77|Size8000, refcount1, activity0|
| Object exclusive lock |43|Actual lock/owner/thread updates|
| Insert page0 |175|Real hash/memq/owner/offset and resident1|
| Insert page1 |182|Real resident2 and internal-page accounting|
| Object unlock |60|Returns|
| UPL cleanup through assertion |404|Actual panic call872D078|

The retained `C-assertion/C-target.json.gz` and `difference.json` compare all
605 ordered nonprivate8-byte-or-smaller accesses, all8464B applicable RAM,
architecture events and exact strict boundary. All1289 original words match
the independent linked C implementation. The assertion extension executes
only eight new words from the saved81006A8 Frame, reusing the earlier prefix.

The true template changes two important states relative to the old explicit
object fixture: object flags7C=1C800 select `vm_page_internal_count@AB8159C`,
and the real unlocked rwlock state is00420000. The final exclusive state is
004A0000, lock-group object count5, resident2. The internal counter's explicit
cold C declaration precedes insertion; no finished counter value is supplied.

## Creation reference discovered and connected by the composition

The fresh object's activity count is0. UPL cleanup reads it at81004A4 and
branches to81006A8. The restored assertion path writes the actual panic
arguments (object, source-file pointer, line220B) before calling872D078.
This is the target's required UPL-creation activity reference. Public
`vm_pageout.c:8680..8688` describes its acquisition at UPL creation and
release here. The old postallocator UPL ABI therefore needs its real
creation predecessor before successful cleanup on a freshly initialized
object; activity1 is not an input patch.

The new `vm_page_lifecycle_creation_reference` directly executes the actual
post-lock creation slice80F9D18..80F9D24 between the two inserts and unlock.
It reads activity0, adds/stores1 and retains the original overflow boundary
80FAB70. The raw four-word slice reaches80F9D28. Actual abort then decrements
the reference at81004B0, invokes collapse and unlock, and returns818F850/0.

`checks.json` records `PASS_REAL_OBJECT_INITIALIZED_LIFECYCLE`: eight composed
stages/1414 original words,351 reads/286 writes,8464B applicable RAM and all
architecture events match C. Activity ends0, resident2, lock00420000 and
lock-group count5. The new activity/unlock/abort suffix executes589 words;
the825-word initialization/lock/insertion prefix is reused from its saved
targets. UPL allocation and other creation fields remain explicit input ABI.

Preserved diagnostics include the first interior-bootstrap call without its
outer caller frame, the too-short object destination and the missing
internal-counter boundary. Corrected ABI/storage declarations are separate
inputs; ordered-read proofs reuse their unaffected prefixes.

Run with the existing WSL venv and repository cwd:

```text
python research/vm_bootstrap/object_initialize_check.py --targets-only --assertion-extension
python research/vm_bootstrap/object_initialize_check.py --assertion-extension --reference-name C-assertion
python research/vm_bootstrap/object_initialize_check.py --activity-created --reference-name C-activity-created
```

Native object-zone production, physical page allocation, BootArgs and full
UPL allocation/creation are unresolved. Both the original missing-reference
panic Frame and the completed creation-reference lifecycle Frame are retained.
