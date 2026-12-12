# GPIO register getter/setter

The target leaves are88D8..8938 (getter) and8938..8998 (setter).
`runtime_gpio_io_reference` reads the actual object's64-bit count at+40,
compares the full unsigned64-bit index, then reads the actual base at+48.
It issues a32-bit Bus read at88F4 or write at8954 to`base+(index<<2)`.
Getter zero-extends W0; setter stores W2's low32 bits and returns its
unchanged receiver in X0. Every supplied MMIO observation/admission belongs
to the caller's Bus. Written values do not become future read inputs.

The previously constructed GPIO20006BA6F8 has count8 and base501880020.
These confirmed scalar fields seed a separate, explicit finite function ABI
for the new checks; the original constructor/Bus is not rerun or modified.
Additional count0/1/3 cases are labeled new software inputs. Device reads
use one-use explicit32-bit observations, writes use explicit write-only
sinks, and their address space has no ordinary-RAM backing in the model.
The Unicorn scratch mapping needed to dispatch its hooks is not a Device
input: missing reads/writes stop before consuming a value or recording a
transaction. All Device transactions are saved separately in order.

An out-of-range index follows the original assertion setup and stops before
the unknown291A4 call, at892C/getter or898C/setter, status4/missing291A4.
No base/MMIO access occurs on this path. The C result records the original
X0 assertion argumentBA03F. The assertion body and its nonreturning loop
remain strict. Missing count/base/MMIO preserves its exact original PC,
address,width and earlier accesses. The API is the nonstack method ABI;
original full Frames/private-stack snapshots remain in each saved target.

The checker first saves every finite input and original-word Unicorn target,
then executes this independent C implementation. It compares returned X0 or
strict boundary, ordered nonstack reads/writes, all nonstack RAM and the
separate Device transaction/observation state. No live hardware observation
or successful assertion/transport service is introduced.

The18 new ABIs passed against202 retired original instructions:9 valid
getter/setter calls,5 out-of-range assertion boundaries and4 missing-input
boundaries. Counts0/1/3/8, first/last valid indices, full64-bit invalid index,
32-bit zero/sign/all-ones values and W2 truncation are covered. The4 getter
observations and5 setter write-only sinks are independent finite inputs.
Missing Device read88F4/write8954, missing count88E4 and missing base8950
retain their exact PC/address/width. No constructor, RTOS or parent runtime
case was rerun; actual hardware observations are0.

Unicorn's raised read-hook exception can still overwrite the destination
register with dispatch-scratch zero. The immutable raw targets preserve
that behavior. Separate `*-strict-frame-adapter.json` receipts restore the
unexecuted load's old destination from its cached original entry or last
actual LDR evidence. The88F4 case restores its unchanged entry receiver;
88E4 restores entry X8;8950 restores X8 from the actual preceding8944 read.
No missing MMIO value is introduced. This checker correction used the saved
18 C outputs and targets, with no further C/Unicorn run. Future target
captures also save the full Frame immediately before the faulting word.

Evidence: `Q/ane-gpio-io/{checks,cases,source}.json`, each `*-input.json.gz`,
`*-target.json.gz` and `*-C.json.gz`. All targets preceded the C calls, and
C outputs preceded comparisons. Existing WSL venv command from R:

```text
python research/ane_ap_notify/mmu_runtime_gpio_io_check.py
```

The passing inputs are consumed with `--cached-reference` thereafter.
291A4 assertion execution and live GPIO Device values remain dependencies.
