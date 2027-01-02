/* Build against the unedited public XNU141.1 ARM64 boot_args and parser;
 * target142.1 words independently establish each field actually consumed. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include BOOT_HEADER_SOURCE
#undef __x86_64__
#define __arm64__ 1
static char *command_line;
char *PE_boot_args(void) { return command_line; }
int IODTGetDefault(const char *key,void *address,unsigned length) {
    (void)key;(void)address;(void)length;abort();
}
#include BOOTARGS_SOURCE

size_t ane_boot_command_offset(void) { return offsetof(boot_args,CommandLine); }
size_t ane_boot_dt_pointer_offset(void) { return offsetof(boot_args,deviceTreeP); }
size_t ane_boot_dt_length_offset(void) { return offsetof(boot_args,deviceTreeLength); }
int ane_boot_lookup(char *line,const char *key,uint32_t *out) {
    command_line=line;return PE_parse_boot_argn(key,out,4);
}

/* Target 8eb193c/1944/1948/1984 and the actual four-byte OSData consumer.
 * Input is the archived property content after the target registry import. */
void ane_boot_config_inputs(uint8_t *driver,uint32_t ane_type) {
    const uint32_t zero=0;
    memcpy(driver+0x15c,&zero,4);
    memcpy(driver+0xe120,&zero,4);
    memcpy(driver+0xe118,&zero,4);
    driver[0xde]=0;
    memcpy(driver+0x15c,&ane_type,4);
}
