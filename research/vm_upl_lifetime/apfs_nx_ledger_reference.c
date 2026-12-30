/* Normal active task ledgers. Compare the whole object, including small
 * entry padding from the supplied zeroed stock. Layout and defaults follow
 * osfmk/kern/ledger.h:67-111 and ledger.c:640-704 (XNU 10063.141.1). */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

struct ledger_head {
    uint64_t id;
    uint32_t references, size;
    uint64_t template_address;
};

struct small_entry {
    uint32_t flags, padding;
    uint64_t credit;
};

struct full_entry {
    uint32_t flags;
    uint16_t warning;
    int16_t diagnostic;
    int64_t limit, credit, debit;
    uint64_t period, last_refill;
};

struct entry_template {
    char key[32], group[32], units[32];
    uint32_t flags;
    uint16_t width, index;
    uint64_t callback;
};

_Static_assert(sizeof(struct ledger_head)==24, "ledger header");
_Static_assert(sizeof(struct full_entry)==48, "full ledger entry");
_Static_assert(sizeof(struct small_entry)==16, "small ledger entry");
_Static_assert(sizeof(struct entry_template)==112, "template entry");

size_t instantiate_active(uint8_t *out, size_t capacity, uint64_t id,
                          uint64_t template_address, const uint8_t *table,
                          size_t count)
{
    const size_t base=sizeof(struct ledger_head);
    size_t offset=0;
    if (capacity<base) return 0;
    for (size_t i=0;i<count;i++) {
        struct entry_template entry;
        memcpy(&entry,table+i*sizeof(entry),sizeof(entry));
        if (entry.index*sizeof(struct small_entry)!=offset ||
            entry.width>capacity-base-offset) return 0;
        uint8_t *dst=out+base+offset;
        if (entry.width==sizeof(struct full_entry)) {
            struct full_entry full={
                .flags=entry.flags | (entry.callback ? 0x20u : 0u),
                .warning=UINT16_MAX, .diagnostic=-1, .limit=INT64_MAX
            };
            memcpy(dst,&full,sizeof(full));
        } else if (entry.width==sizeof(struct small_entry)) {
            struct small_entry small={.flags=entry.flags};
            memcpy(dst,&small,sizeof(small));
        } else return 0;
        offset+=entry.width;
    }
    if (offset>UINT16_MAX) return 0;
    struct ledger_head header={id,1,(uint32_t)offset,template_address};
    memcpy(out,&header,base);
    return base+offset;
}
