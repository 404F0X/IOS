#ifndef VM_BOOTSTRAP_EARLY_MAP_PRNG_H
#define VM_BOOTSTRAP_EARLY_MAP_PRNG_H
#include "../typed_heap/iomalloc_allocator.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word generator,buffer,generated_words,collected_bits;
 unsigned status,returned;
} early_prng_result;
/* Entries8138C34(random_bool_init),8138D14(random_bool_gen_bits).
 * All generator/cache storage belongs to the supplied Bus. Profile1 means
 * serialized CASA, not successful lock acquisition or supplied random output.
 * read_frandom remains a strict real callback unless invoke executes it.
 * init is void: value is undefined there. Bits returns its actual u32 value. */
int vm_early_prng_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,early_prng_result*);
/* Independent semantic crypto boundary: computes SHA256(entropy), standard
 * NIST HMAC-DRBG init/generate/update with "xnu early random" and nonce.
 * Results are not written into bool-gen/cache; real random_bool_init must
 * call the actual DRBG generator, then publish its state/lock fields. */
typedef struct {unsigned char digest[32],key[32],value[32],early_random[8];mapper_word reseed_counter;} early_prng_entropy_result;
int vm_early_prng_entropy_derive(const unsigned char entropy[64],mapper_word nonce,early_prng_entropy_result*);
/* Real DRBG callback81379E4's no-additional-input semantic path. Reads its
 * own custom/digest/key/value/counter on the supplied Bus, computes output,
 * and advances key/value/counter. Internal SHA/HMAC beats are not projected. */
int vm_early_prng_drbg_generate(const mapper_bus*,mapper_word object,
 mapper_word bytes,mapper_word destination,mapper_word return_pc,early_prng_result*);
/* Semantic composition of actual Args copy/publish -> early_random ->
 * random_bool_init. Args source and all destination/storage bytes must be on
 * this Bus. No seed/cache result is an input. Counter is action8 at8138544;
 * real PACIA sites use action10(pointer)->signed pointer; action9 authenticates
 * init's real BLRAA. Both callbacks require the explicit recipient IA profile.
 * Compared against complete persistent RAM, not inner crypto access beats. */
int vm_early_prng_bootstrap_reference(const mapper_bus*,mapper_word args_source,
 mapper_word generator,mapper_word return_pc,unsigned profile,early_prng_result*);
#endif
