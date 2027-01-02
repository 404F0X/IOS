# Original ADT serialization and publication component

The original m1n1 ADT parser/constructor/build now executes on both the
21-entry source-loader memory-map ADT and the real T8132 DeviceTree template.
The actual four-statement `HV.start:2327-2330` block builds the tree, checks
capacity and performs a captured real `iface.writemem`. The independent C
recursively parses the original input wire tree, applies explicit raw property
edits, recalculates every count/span/padding/child offset, serializes a new
buffer and publishes it. Completed original build bytes are never C inputs.

Source pin: AsahiLinux/m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd`, GPL-2.0-or-later, under
`P/sources/m1n1-<commit>/proxyclient/m1n1/`:

- `adt.py:10-21`: real property/node wire definitions, template-size flag,
  recursive children and four-byte alignment.
- `adt.py:537-577`: actual `ADTNode` constructor including required name and
  typed property parsing; input parsing is `ADTNodeStruct.parse` followed by
  this constructor. There is no separate original `ADTNode.parse` method.
- `adt.py:784-804`: actual `tostruct/build`, preserving insertion order.
- `hv/__init__.py:2327-2330`: complete unmodified publication block, selected
  by AST without the preceding unrelated hypervisor/MMIO setup.
- Existing `secure_dt_check.py:encode_node` supplies only raw input geometry
  through an isolated AST extraction; its old fixtures are not imported/run.

## ABI and boundaries

Python `source_publish(raw, edits, address=..., capacity=...)` executes the
original parser and builder. Edits are ordered `{path,key,data,kind}` records;
`data` is hexadecimal raw bytes. `kind` is `set-raw` (default) or `delete`.
Setting raw bytes explicitly clears that property's old Python type/template
binding; this operation is an explicit raw-component edit, not an inferred
native loader action. Paths use existing children; missing nodes/properties
retain original exceptions. Empty properties and recursive child order work.

C `vm_sptm_adt_source_reference` takes the same original raw tree, edit array,
layout and real write callback. `known_capacity/known_address` distinguish
missing source context from zero values. Capacity uses the actual source's
16KiB rounding; a write occurs only after the full build and capacity check.
Callback returns1 for a committed write and0 for missing backing, without
committing a failed write. See the adjacent header for statuses/result fields.

The C component rebuilds the wire representation and raw edits. Python's
large path-specific `parse_prop` typed-codec library remains the original
source's responsibility; this is not a C replacement for that high-level
object API or every malformed typed-property validation. Complete valid real
T8132 input and all properties are compared against the original full build.
C uses canonical ASCII property/node names and depth<=128; unsupported wire
names or deeper trees stop explicitly.

## New results

`Q/sptm-adt-source/checks.json`: **PASS_SPTM_ADT_SOURCE**,13 new cases,
5 complete publications,601632 fully compared bytes and publication addresses.
All actual original results were saved in `source-original.json` before C
compilation/execution; detailed comparison JSONs are beside it.

Passing publications include the actual T8132 template, that template with all
21 committed loader fields applied as explicit raw edits, the standalone
21-entry memory-map ADT, and nested software trees. The nested case changes
values from3 to6 and1 to9 bytes (changing padding and downstream offsets),
adds an empty property and deletes an existing property. A nonzero input pad
byte is rebuilt as the original zero padding.

Pending cases cover insufficient capacity, missing `devtree_size`, missing
publish address, missing node `name`, missing edit node, deletion of an unknown
property, missing root wire field and unknown publication backing. Source
exceptions and full build completion are retained; C agrees on pending state,
parse/build completion and every complete publication.

```text
wsl -d Codex-AppleResearch -u researcher --cd <R-under-/mnt/c> -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_adt_source_check.py
```

Inputs remain explicit source-prefix/template ADTs, not native finalDT. This
component inserts no RTBuddySeg, LPOL or other missing runtime values and does
not advance the continuous loader beyond its upstream dependencies. No old
passed scope was rerun. All new results/builds use the root's Q-to-G junction.
