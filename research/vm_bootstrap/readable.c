/* Public-XNU-shaped kmem_init constructor/publication. Reuse the accepted
 * allocator's independent semantic implementation, rather than supplying
 * an element address or executing guest allocator services in this model. */
#include "../apfs_pageout/early_vm_inventory_readable.c"
typedef U(*Sign)(U pointer,U modifier);
int kernel_map_publish(API*a,U k,U thread,Created*r,Sign sign){
 U n,owners=k+0xac68dc0,global=k+0x7ad2798;
 TRY(rd(a,k+0xac68db8,4,&n));if(n>=16)return -50;
 TRY(wr(a,k+0xac68db8,4,n+1));TRY(wr(a,owners+n*8,8,global));
 U min=0xfffffe0000000000ULL,max=0xfffffe8fffffffffULL;
 TRY(allocate_one(a,k,thread,15,&r->map));U map=r->map;
 TRY(wr(a,map+0x10,8,map+0x10));TRY(wr(a,map+0x18,8,map+0x10));
 TRY(wr(a,map+0x38,8,0));TRY(wr(a,map+0x36,2,0));TRY(wr(a,map+0x34,2,14));
 TRY(wr(a,map+0x50,8,INT64_MAX));TRY(wr(a,map+0x58,8,INT64_MAX));
 TRY(wr(a,map+0x60,8,0xfc0000000ULL));TRY(wr(a,map+0x70,4,1));
 U pmap=sign(k+0xab81820,((map+0x40)&0xffffffffffffULL)|0x250c000000000000ULL);
 TRY(wr(a,map+0x40,8,pmap));TRY(wr(a,map+0x20,8,min));TRY(wr(a,map+0x28,8,max));
 TRY(wr(a,map+0xc0,8,map+0x10));TRY(wr(a,map+0xb0,8,map+0x10));
 TRY(allocate_one(a,k,thread,17,&r->holes));U hole=r->holes;
 TRY(wr(a,hole+0x10,8,min));TRY(wr(a,hole+0x18,8,max));
 TRY(wr(a,map+0xb8,8,hole));TRY(wr(a,map+0xc0,8,hole));
 TRY(wr(a,hole,8,hole));TRY(wr(a,hole+8,8,hole));
 TRY(wr(a,map+0xc8,4,0x80));TRY(wr(a,map+0xcc,4,0));
 uint8_t lock[8];TRY(a->read(a->context,k+0x700da10,lock,8));
 TRY(a->write(a->context,map,lock,8));TRY(wr(a,map+8,2,0));
 TRY(rd(a,k+0x79d672c,4,&n));TRY(wr(a,map+10,2,0x42^((n>>15)&2)));
 TRY(wr(a,map+12,4,0));TRY(rd(a,k+0xab40bc0,4,&n));TRY(wr(a,k+0xab40bc0,4,(uint32_t)(n+1)));
 TRY(rd(a,k+0xab40bb0,4,&n));if(n&0x80000000){TRY(rd(a,k+0xab40bac,4,&n));TRY(wr(a,k+0xab40bac,4,(uint32_t)(n+1)));}
 return wr(a,global,8,map);
}

/* First fixed permanent NOACCESS region. At the current real resource
 * boundary the entry is linked, but vm_map_entry_insert has not yet added
 * map->size or saved the lookup hint: code-signing association runs first.
 * This model implements the empty-map branch, not arbitrary map insertion. */
int kernel_first_region(API*a,U k,U thread,U*entry,U*fault,Sign auth){
 U map,start,max,shift,n,lock,tid,hole,pmap,attr;
 TRY(rd(a,k+0x7ad2798,8,&map));TRY(rd(a,map+0x20,8,&start));
 TRY(rd(a,map+0x28,8,&max));TRY(rd(a,map+0x34,2,&shift));
 if(start!=k||shift!=14||max<start+0x1000000000ULL)return -60;
 TRY(rd(a,map+0x30,4,&n));if(n)return -61;
 TRY(rd(a,thread+0x204,4,&n));TRY(wr(a,thread+0x204,4,n+1));
 TRY(rd(a,map+8,4,&lock));if(lock&0xdffff)return -62;
 TRY(wr(a,map+8,4,lock|0x80000));
 TRY(rd(a,thread+0x4a0,4,&tid));TRY(wr(a,map+12,4,tid));
 TRY(allocate_one(a,k,thread,16,entry));U e=*entry,end=start+0x1000000000ULL;
 TRY(wr(a,e+0x10,8,start));TRY(wr(a,e+0x18,8,end));
 TRY(wr(a,e+0x38,8,0));TRY(wr(a,e+0x40,8,0));
 /* inheritance COPY, use_pmap, permanent; no backing object/protection. */
 TRY(wr(a,e+0x48,4,(1U<<15)|(1U<<17)|(1U<<19)));
 TRY(wr(a,map+0x30,4,1));
 TRY(wr(a,e,8,map+0x10));TRY(wr(a,e+8,8,map+0x10));
 TRY(wr(a,map+0x10,8,e));TRY(wr(a,map+0x18,8,e));
 /* First RB root has null children, null parent and black color. */
 TRY(wr(a,e+0x20,8,0));TRY(wr(a,e+0x28,8,0));TRY(wr(a,e+0x30,8,0));
 TRY(wr(a,map+0x38,8,e+0x20));
 TRY(rd(a,map+0xc0,8,&hole));TRY(rd(a,hole+0x10,8,&n));if(n!=start)return -63;
 TRY(wr(a,hole+0x10,8,end));TRY(wr(a,map+0xb8,8,hole));
 TRY(rd(a,map+0x40,8,&pmap));pmap=auth(pmap,((map+0x40)&0xffffffffffffULL)|0x250c000000000000ULL);
 TRY(rd(a,pmap+0x20,8,&attr));*fault=attr+0x4c;
 return rd(a,*fault,1,&n);
}
