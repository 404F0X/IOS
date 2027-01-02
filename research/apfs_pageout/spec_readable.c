/* Target ABI names from XNU10063.141.1 plus IOStorageFamily raw words.
 * API services execute the retained real kernel allocators/vnode constructors;
 * vector publication, bdevvp request, and specfs/driver routing stay readable. */
#include <stdint.h>
#include <stddef.h>
typedef uint64_t U;
typedef struct {
 int(*read)(U,unsigned,U*); int(*write)(U,unsigned,U);
 int(*call)(U,U*,unsigned,U*); int(*auth)(U,U,U*);
} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(a,n,v) do {if(api->read((a),(n),&(v)))return 1;}while(0)
#define W(a,n,v) do {if(api->write((a),(n),(v)))return 1;}while(0)
#define CALL(pc,argv,n,v) do {if(api->call((pc),(argv),(n),&(v)))return 1;}while(0)
int spec_vectors(API*api){
 U num,desc,cell,vec,entries,op,fn,slot,flag,default_slot,def,ignore;
 R(B+0xab86b50,4,num);R(B+0xab37b30,4,default_slot);
 for(U i=0;;i++){
  R(B+0xab30740+i*8,8,desc);if(!desc)break;
  R(desc,8,cell);R(cell,8,vec);
  if(!vec){U args[]={B+0xab61000,num*8,7};CALL(B+0x8085140,args,3,vec);W(cell,8,vec);}
  R(desc+8,8,entries);
  for(U j=0;;j++){
   R(entries+j*16,8,op);if(!op)break;
   R(op+0x12,1,flag);if(flag&1)continue;
   R(op,4,slot);R(entries+j*16+8,8,fn);W(vec+slot*8,8,fn);
  }
 }
 for(U i=0;;i++){
  R(B+0xab30740+i*8,8,desc);if(!desc)break;
  R(desc,8,cell);R(cell,8,vec);R(vec+default_slot*8,8,def);
  for(U j=0;j<num;j++){R(vec+j*8,8,fn);if(!fn)W(vec+j*8,8,def);}
 }
 return 0;
}
int bdevvp_construct(API*api,U dev,U thread,U params,U output){
 U vec,ret,vnode,flag;
 for(U i=0;i<0x58;i+=8)W(params+i,8,0);
 R(B+0xab8d1d0,8,vec);
 W(params+8,4,3);W(params+0x10,8,B+0x706221f);
 W(params+0x28,8,vec);W(params+0x38,4,dev);W(params+0x50,4,3);
 W(output,8,0);
 U args[]={0,0x58,params,output,2};CALL(B+0x81a350c,args,5,ret);if(ret)return 2;
 R(output,8,vnode);R(vnode+0x54,4,flag);W(vnode+0x54,4,flag|0x20);W(vnode+0x72,2,0);
 U ref[]={vnode,0,0};CALL(B+0x81a4c3c,ref,3,ret);return ret?2:0;
}
int register_block_driver(API*api,U major){
 U args[]={major,B+0xadf5e10},ret;CALL(B+0x857c328,args,2,ret);
 return ret==major?0:2;
}
int spec_block_ioctl(API*api,U args,U*target,U*values,U*missing){
 U vnode,context,thread,proc,signed_info,info,dev,type,fn,registry,count;
 R(args+8,8,vnode);R(args+0x28,8,context);R(context,8,thread);
 U cp[]={thread&~UINT64_C(1)};CALL(B+0x80909d4,cp,1,proc);
 R(vnode+0x78,8,signed_info);
 if(api->auth(signed_info,((vnode+0x78)&UINT64_C(0xffffffffffff))|(UINT64_C(0x26e)<<48),&info))return 1;
 R(info+0x18,4,dev);R(vnode+0x70,2,type);if(type!=3)return 2;
 R(B+0xab3bb78+(dev>>24)*0x38+0x18,8,fn);
 if(api->auth(fn,0x495f,target))return 1;
 values[0]=dev;R(args+0x10,8,values[1]);R(args+0x18,8,values[2]);R(args+0x20,4,values[3]);values[4]=proc;
 /* IOMediaBSDClient's block ioctl a15f35c checks the minor table first. */
 R(B+0xadf6068,8,registry);*missing=registry+8;
 if(api->read(registry+8,4,&count))return 1;
 return 2;
}
