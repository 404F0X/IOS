/* Independent readable PE publication and bounded ADT CPU inspection. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static uint64_t le(const uint8_t *p, size_t n) {
    uint64_t v=0;
    for(size_t i=0;i<n;i++)v|=(uint64_t)p[i]<<(8*i);
    return v;
}

/* PE initialized, bootArgs, DT root/size/end/initialized; no guest writes. */
int topology_pe_publication(const uint8_t *args, size_t bytes,
                            uint64_t args_address, uint64_t out[6]) {
    if(bytes<0x6c)return -1;
    uint64_t base=le(args+0x60,8),size=le(args+0x68,4);
    if(base+size<base)return -2;
    out[0]=1;out[1]=args_address;out[2]=base;
    out[3]=size;out[4]=base+size;out[5]=(base!=0);
    return 0;
}

typedef struct {
    const uint8_t *data;
    size_t bytes;
    uint64_t count,first_reg;
    int first_seen;
    uint8_t *rows;
    size_t capacity;
} DT;
static int node(DT *dt,size_t *cursor,int parent_is_cpus) {
    size_t p=*cursor;
    if(p>dt->bytes||dt->bytes-p<8)return -1;
    uint64_t props=le(dt->data+p,4),children=le(dt->data+p+4,4);p+=8;
    int is_cpus=0,has_reg=0;uint64_t reg=0;
    for(uint64_t i=0;i<props;i++) {
        if(p>dt->bytes||dt->bytes-p<36)return -1;
        const uint8_t *name=dt->data+p;
        uint64_t size=le(name+32,4)&0x7fffffff;
        p+=36;
        if(size>dt->bytes-p)return -1;
        const uint8_t *value=dt->data+p;
        if(!memcmp(name,"name\0",5)&&size>=5&&!memcmp(value,"cpus\0",5))is_cpus=1;
        if(!memcmp(name,"reg\0",4)&&size>0&&size<=8){reg=le(value,(size_t)size);has_reg=1;}
        if(size>SIZE_MAX-p-3)return -1;
        p=(p+(size_t)size+3)&~(size_t)3;
    }
    if(parent_is_cpus) {
        if(!has_reg)return -2;
        if(dt->rows) {
            if(dt->count>=dt->capacity)return -3;
            uint8_t *field=dt->rows+dt->count*0x78+4;
            for(unsigned i=0;i<4;i++)field[i]=(uint8_t)(reg>>(8*i));
        }
        if(!dt->first_seen){dt->first_reg=reg;dt->first_seen=1;}
        dt->count++;
    }
    for(uint64_t i=0;i<children;i++)if(node(dt,&p,is_cpus))return -1;
    *cursor=p;return 0;
}

int topology_dt_cpus(const uint8_t *data,size_t bytes,uint64_t out[2]) {
    DT dt={.data=data,.bytes=bytes};size_t cursor=0;
    if(node(&dt,&cursor,0)||cursor!=bytes||!dt.first_seen)return -1;
    out[0]=dt.count;out[1]=dt.first_reg;return 0;
}

/* ml_parse_cpu_topology: project only the 32-bit phys_id field into each
 * target row. Commit to the caller only after parsing the whole subtree. */
int topology_dt_phys_ids(const uint8_t *data, size_t bytes, uint8_t rows[10*0x78]) {
    if (!data || !rows) return -1;
    uint8_t pending[10*0x78];
    DT dt={.data=data,.bytes=bytes,.rows=pending,.capacity=10};
    size_t cursor=0;
    if (node(&dt,&cursor,0) || cursor!=bytes || dt.count!=10) return -1;
    for (size_t i=0;i<10;i++) {
        size_t offset=i*0x78+4;
        memcpy(rows+offset,pending+offset,4);
    }
    return 0;
}
