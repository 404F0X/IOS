/* Independent bounded semantics: typed context free, APFS fallback publication,
 * and blockmap's no-allocated-stream error. Kernel locks remain real services. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);int(*call)(U,U*,unsigned,U*);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
int context_free_publish(API*api,U context,U thread,U device,U*out){
 U zone,table,header,security,site_stats,size,offset,reciprocal,low,high;
 U cache,cpu,index,depth,count,capacity,slots,freed,fallback;
 R(B+0x7ad98e0,8,zone);R(B+0x7ad98e8,8,site_stats);
 R(B+0x79d3b18,8,table);R(table+((context>>14)&0xffffffff)*16,2,header);
 index=header&0x3ff;if(zone!=B+0xab60f40+index*0xc0)return 2;
 R(B+0x79d69a8+index*4,4,security);if((security&0x300)==0x200)return 2;
 R(zone+0x34,2,size);if(size!=16)return 2;
 /* kfree_type clears the element before its validated small-zone free. */
 W(context,8,0);W(context+8,8,0);
 R(B+0x79d3ab0,8,low);R(B+0x79d3ab8,8,high);
 R(zone+0x30,4,reciprocal);R(zone+0x36,2,offset);
 if(context<low||context>=high||(header&0xf000)==0xe000||
    (uint32_t)(reciprocal*((context&0x3fff)-offset))>=reciprocal)return 2;
 R(thread+0x1a0,8,cpu);R(cpu,2,index);index=(U)(uint32_t)(int16_t)index<<14;
 R(thread+0x1a8,4,depth);if(!depth||depth==0xffffffff)return 2;
 R(zone+0x40,8,cache);if(!cache)return 2;cache+=index;
 R(cache+6,2,count);R(B+0x79d67b8,2,capacity);if(count>=capacity)return 2;
 R(cache+0x10,8,slots);R(site_stats+index+8,8,freed);
 W(thread+0x1a8,4,depth+1);W(site_stats+index+8,8,freed+size);
 W(cache+6,2,count+1);W(slots+count*8,8,context);W(thread+0x1a8,4,depth);
 /* vfs_context_rele returns, then provider getter loads its own fallback. */
 R(0x30fd8,4,fallback);W(device+0x4f4,4,fallback);W(device+0x4f0,4,fallback);
 *out=fallback;return 0;
}
int blockmap_unallocated_stream(API*api,U volume,U args,U*out){
 U selected,container,device,blocksize,unit,ratio,vnode,node,flags,mode,offset,ignored;
 R(volume+0x380,8,selected);R(volume+0xd0,8,container);
 if(!selected)selected=container+0xc8;R(selected,8,device);
 R(device+0x4f4,4,blocksize);R(container+0x140,4,unit);R(container+0x144,4,ratio);
 if(blocksize!=512||unit!=512||ratio!=8)return 2;
 R(args+8,8,vnode);R(vnode+0xe0,8,node);if(!node)return 2;
 R(volume+0x2170,8,ignored);if(ignored)return 2;
 R(node+0x88,2,mode);if((mode&0xf000)==0x4000)return 2;
 R(volume+0x121,1,flags);if(flags&0x20)return 2;
 R(node+0x98,8,flags);if(flags&((U)1<<4))return 2;
 U lock[]={node+0xa0};if(api->call(B+0x802dcbc,lock,1,&ignored))return 1;
 /* Type8 xfield records use 4B descriptors and 8B aligned data payloads. */
 U count,descriptors,data,skip=0,stream=0;
 R(node+0x148,2,count);R(node+0x150,8,descriptors);R(node+0x158,8,data);
 for(U j=0;j<count;j++){
  U type,length;R(descriptors+j*4,1,type);R(descriptors+j*4+2,2,length);
  if(type==8){if(length==0x28)stream=data+skip;break;}skip+=(length+7)&0x1fff8;
 }
 U error=34;R(args+0x10,8,offset);
 if(stream){U allocated;R(stream+8,8,allocated);if(offset<allocated)return 2;}
 if(api->call(B+0x802e8ac,lock,1,&ignored))return 1;
 *out=error;return 0;
}
