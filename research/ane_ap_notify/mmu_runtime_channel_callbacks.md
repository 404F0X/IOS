# Channel callback-table producer

The early `72F4` handshake function installs the callback table before its
later `7478` post-ready consumer. A consumer-only function ABI therefore
needs this earlier producer as a separate ordered predecessor.

The exact argument-production fragment is `7314..7370`: MOVs preserve the
incoming handshake arguments in X19..X26; ADR/ADRP/ADD produce X0=`7B24`,
X1=`7B28`, X2=`58DC`, X3=`5940`, X4=`4B81B0`, X5=`61D0`, X6=`6234`.
X7 is separately preserved in X21. `736C BL3C03C` publishes eight fields
from **seven consumed argument registers and a compiled zero**:

| Original STP | First8B | Second8B |
| --- | --- | --- |
| `3C044` | `50BE48=X0=7B24` | `50BE50=X1=7B28` |
| `3C048` | `50BE78=X3=5940` | `50BE80=X4=4B81B0` |
| `3C04C` | `50BE58=XZR=0` | `50BE60=X5=61D0` |
| `3C050` | `50BE68=X6=6234` | `50BE70=X2=58DC` |

`runtime_channel_callbacks_reference(bus, 0x7314, incoming_x0_to_x7,
0x7370, &result)` performs this complete fragment's RAM algorithm.
Entry `3C03C` also accepts caller-provided arguments and caller return PC.
It reports the produced argument values, X0 result, exact pending write,
and committed write count. Private caller GPR preserves are covered by
original-word execution rather than this RAM ABI.

`../../ane-channel-callbacks/checks.json` records **2 new ABIs /34 original
words/C PASS**, saved original targets preceding C execution:

* `actual-caller-publishes-table`:30 words, eight real writes, return7370.
* `publisher-partial-missing-write`:4 retired words, strict `3C04C` missing
  `50BE60`,8B, with the preceding five writes retained. Its supplied X7 is
  all ones while the `50BE58` slot is still the actual compiled zero.

Ordered writes, all declared nonstack RAM, strict failure, Device receipts
and DAIF match. The successful input adds only 64B unspecified `CC` raw
writable backing. The target's STPs produce the contents. This fragment has
no private stack writes, allocation, shared-buffer backing, Device access,
IRQ or cache-maintenance success input.

`all-pools-input-after-callbacks.json.gz` retains the incoming all-pools
Frame from the preceding explicit alignment producer and the same sequential
Bus's actual callback-table output. No pool or host instructions execute in
this checker. It is a new ordered software ancestor, not an insertion into
the active `3C098` consumer and not execution of the complete handshake.
The actual GPIO7 host response remains outside this producer.

The target callback boundaries are recorded verbatim in `source.json`:

* `7B24..7B28` is exactly `B93BEC`, the existing actual calloc algorithm.
  Objects now resolve this real trampoline to that algorithm on their Bus.
* `7B28..7B2C` is exactly `B93B4C`, the real release path.
* `61D0..6234` is the full buffer-nonnull/cache-clean wrapper. Nonnull X0
  calls `95974` at `61E8`, preserves the original buffer across that call,
  and returns it at `61FC`. Null X0 reaches the assertion path at `6200`,
  with actual panic call `6228 ->291A4`.
* `95974..959AC` first reads the current cache state `D9D70` at `95978`.
  Zero returns at `959A4`; nonzero reads threshold `D9D68`, chooses the
  `A53B8` maintenance helper when length exceeds it, or reads `D9D78` and
  enters `959AC` with original flags. The objects C prefix executes these
  real reads and preserves unresolved maintenance calls. It supplies no
  cold guard, granule, cache operation or flush-success value.

The callback producer cases do not call the newly connected allocator or
cache wrapper. Their next actual consumer execution provides that separate
coverage; the old constructor, alignment, pool and handshake inputs are not
rerun here.
