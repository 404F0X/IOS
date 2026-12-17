/* 21G93/21G101 APFS new-volume defaults, A7CBEAC. A mounted APSB is
 * read separately. In particular this routine does not set apfs_fs_flags. */
#include "apfs_volume.h"

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))

static int store(const mapper_bus *bus,apfs_query_result *out,U pc,U addr,unsigned n,U v){
    if(!bus || !bus->write || !bus->write(bus->opaque,pc,addr,n,v)){
        out->stop=pc;out->missing=addr;out->width=n;out->status=2;
        return 0;
    }
    out->writes++;
    return 1;
}

int apfs_volume_header_reference(const mapper_bus *bus,U x[31],U *sp,
                                 const upl_context_free_cpu *cpu,apfs_query_result *out){
    (void)cpu;
    if(!out || !sp || !x)return 4;
    *out=(apfs_query_result){0};
    U header=x[0],trees=0;
    if(!store(bus,out,K(a7cbeb8),header+0x20,4,0x42535041) ||
       !store(bus,out,K(a7cbebc),header+0x28,8,0) ||
       !store(bus,out,K(a7cbebc),header+0x30,8,0) ||
       !store(bus,out,K(a7cbec0),header+0x38,8,0))return 2;
    if(!bus->read || !bus->read(bus->opaque,K(a7cbec8),K(7956230),8,&trees)){
        out->stop=K(a7cbec8);out->missing=K(7956230);out->width=8;out->status=1;
        return 1;
    }
    out->reads++;
    U type=0x40000002;
    if(!store(bus,out,K(a7cbecc),header+0x74,8,trees) ||
       !store(bus,out,K(a7cbedc),header+0x7c,4,type) ||
       !store(bus,out,K(a7cbee0),header+0x410,8,type|(type<<32)) ||
       !store(bus,out,K(a7cbee8),header+0x42c,4,2) ||
       !store(bus,out,K(a7cbeec),header+0x450,4,2))return 2;
    x[8]=2;x[0]=0;
    out->stop=x[30];out->returned=1;
    return 0;
}
