/* Readable active IRQ accounting, T8132 ANE original-word binding.
 * Embedded by mmu_runtime_timer.c so its original one-file build/API remains
 * usable. This file alone can also be compiled against the service table. */
#include "mmu_runtime_timer_accounting.h"

void timer_accounting_phase(const timer_accounting_services *s,
                             uint32_t phase,uint32_t require_started)
{
    uint64_t flags=s->read(s->opaque,0xa4ab0,0xb0380,1);
    if(!(flags&0x10))return;
    if(!s->read(s->opaque,0xa4ac0,0x50acb1,1))return;
    if(s->read(s->opaque,0xa4ac8,0x50acb6,1))return;
    if(s->read(s->opaque,0xa4ad0,0x50acb5,1)==phase)return;
    (void)s->disable_irq(s->opaque);
    uint64_t now=s->ticks(s->opaque,0xa4af8,0xa54d8,0xa54dc);
    uint64_t previous=s->read(s->opaque,0xa4b08,0x50acc0,8);
    if(require_started){
        uint64_t object=s->read(s->opaque,0xa4b14,0x50ab18,8);
        if(!s->read(s->opaque,0xa4b18,object+0x20,8))return;
    }
    uint64_t elapsed=now-previous;
    s->write(s->opaque,0xa4b28,0x50acb5,1,phase);
    uint32_t event=((uint32_t)elapsed<<4)|(phase?0xbu:3u);
    /* a4880 owns the following trace transport. Its register/MMIO inputs
     * are not manufactured by the accounting model. */
    s->external(s->opaque,0xa4b40,0xa4880,event,0);
}

void timer_accounting_start(const timer_accounting_services *s,
                             uint64_t object,uint64_t timestamp)
{
    s->write(s->opaque,0xa52d4,object+0x20,8,timestamp);
    uint64_t count=s->read(s->opaque,0xa52d8,object+0x38,8);
    s->write(s->opaque,0xa52e4,object+0x38,8,count+1);
    timer_accounting_phase(s,1,0);
}

void timer_accounting_end(const timer_accounting_services *s,uint64_t timestamp)
{
    uint64_t object=s->read(s->opaque,0xa57f0,0x50ab18,8);
    uint64_t start=s->read(s->opaque,0xa4b74,object+0x20,8);
    if(!start)return;
    /* The target reloads start before raising the byte update indicator.
     * Preserve that load and the exact write order, with unsigned wrap. */
    start=s->read(s->opaque,0xa4b84,object+0x20,8);
    s->write(s->opaque,0xa4b88,0x50ab09,1,1);
    uint64_t delta=timestamp-start;
    uint64_t total=s->read(s->opaque,0xa4b90,object+0x28,8);
    s->write(s->opaque,0xa4b98,object+0x28,8,total+delta);
    s->write(s->opaque,0xa4b9c,object+0x20,8,0);
    s->write(s->opaque,0xa4ba0,0x50ab09,1,0);
}
