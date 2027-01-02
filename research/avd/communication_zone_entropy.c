/* Independent SHA256/HMAC-DRBG reference, reused without target PC cases. */
#include "../apfs_pageout/zone_random_seed_readable.c"
uint64_t zone_entropy_guard(uint64_t random_word) {
    return random_word & ~(UINT64_C(0xff) << 8);
}

typedef struct {
    uint8_t key[32],value[32];
    uint64_t run_random,guard_random,mask,allocation_bytes;
    uint32_t runs,pages,guards,lead_guard;
} ZoneEntropyChoice;

static uint64_t next_early_word(uint8_t key[32],uint8_t value[32]) {
    uint64_t result;
    uint8_t unused[1]={0};
    hmac(key,value,32,value);memcpy(&result,value,sizeof result);
    update(key,value,unused,0);
    return result;
}

/* The executed non-percpu, sequestered, sparse-guard IOBuffer path.
 * Return2 identifies the source's additional random-bits branch, which this
 * finite function intentionally leaves to a separate implementation.
 */
int zone_entropy_sparse_choice(const uint8_t entropy[64],uint64_t nonce,
                              uint32_t chunk_pages,ZoneEntropyChoice *r) {
    RandomResult initial;
    if(!chunk_pages||chunk_pages>16)return 1;
    zone_random_reference(entropy,nonce,&initial);
    memcpy(r->key,initial.key,32);memcpy(r->value,initial.value,32);
    r->run_random=next_early_word(r->key,r->value);
    r->runs=1+(uint32_t)(r->run_random%((16+chunk_pages-1)/chunk_pages));
    r->pages=r->runs*chunk_pages;
    r->guard_random=next_early_word(r->key,r->value);
    uint32_t number=(uint32_t)r->guard_random&0xffff;
    uint32_t bytes=r->pages*0x4000;
    r->guards=bytes/0x10000+(number<bytes%0x10000);
    r->lead_guard=(number&3)==0;
    uint32_t mandatory=1+r->lead_guard;
    if(r->guards>mandatory)return 2;
    r->guards=mandatory;
    r->mask=UINT64_C(1)<<(r->runs-1);
    r->allocation_bytes=(uint64_t)(r->pages+r->guards)*0x4000;
    return 0;
}
