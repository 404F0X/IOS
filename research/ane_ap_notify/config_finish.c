/* T8132 configuration suffix; allocation and nameMatching are explicit services. */
#include <stdint.h>
#include <string.h>

int ane_config_finish(uint8_t *driver, uint8_t *table, uint64_t table_pointer,
                      uint64_t matching_dictionary, const uint8_t *literals,
                      const char *device_name)
{
    const uint32_t sensors[6] = {
        0x0186c000,0x0186c200,0x0186c400,0x0186d000,0x0186d200,0x0186d400};
    const uint32_t packed = 0x10fb0, count = 3, four = 4, five = 5;
    const uint64_t policy = UINT64_C(0xfffffe000acb73d8);
    const uint16_t pair = 0x101;
    memcpy(driver+0x35c8,&table_pointer,8);
    for (unsigned i=0;i<6;i++) memcpy(table+i*16,&sensors[i],4);
    memcpy(driver+0x35c4,&packed,4);
    memcpy(driver+0x388,&matching_dictionary,8);
    memcpy(driver+0xe4,literals,16);
    memcpy(driver+0xf4,literals+16,16);
    memcpy(driver+0x35f0,&policy,8);
    memcpy(driver+0x35f8,&count,4);
    driver[0x35fe]=1;
    memcpy(driver+0x104,literals+32,16);
    memcpy(driver+0x114,literals+48,8);
    driver[0xdd]=1;
    memcpy(driver+0x35a9,&pair,2);
    driver[0x124]=driver[0x3a88]=driver[0x3588]=1;
    memcpy(driver+0xdf,&pair,2);
    driver[0x35b0]=driver[0x11c]=driver[0xd8]=1;
    memcpy(driver+0x300,&four,4);
    memcpy(driver+0x318,&five,4);
    driver[0xd9]=1;
    memcpy(driver+0x3b2a,&pair,2);
    unsigned n=0;
    while (device_name[n] && n<15) { driver[0x3c80+n]=device_name[n];n++; }
    driver[0x3c80+n]=0;
    return 1;
}
