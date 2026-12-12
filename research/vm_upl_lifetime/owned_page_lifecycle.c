#include "owned_page_lifecycle.h"
/* Reuse the independently reconstructed complete producer, not its output. */
#include "../apfs_pageout/available_retype_readable.c"
#include "../sptm_startup_memory/shared_export.c"
int owned_page_retype_reference(owned_page_services *s,owned_page_u64 base,
 owned_page_u64 name,owned_page_u64 old_kind,owned_page_u64 new_kind,
 owned_page_retype_result *out) {
 services callbacks={s->context,s->read,s->write,s->maintain};result r;
 int rc=available_retype_component(&callbacks,base,name,old_kind,new_kind,&r);
 out->stop_pc=r.stop_pc;out->pages=r.pages;out->retyped=r.retyped;
 out->pte_writes=r.pte_writes;out->maintenance=r.maintenance;
 return rc;
}
int owned_page_export_reference(owned_page_services *s,owned_page_u64 base,
 owned_page_export_result *out) {
 struct sptm_export_services callbacks={s->context,s->read,s->write};
 struct sptm_export_result r;
 int rc=sptm_shared_export(&callbacks,base,&r);
 out->stop_pc=r.stop_pc;out->fault_pc=r.fault_pc;return rc;
}

/* Existing libsptm algorithm is shared, while this adapter restores exact
 * instruction PCs and strict mapper_bus transactions for its private ABI. */
#include "../apfs_pageout/shared_metadata_readable.c"
#undef B
#define K_(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus *bus;owned_page_ap_result *r;U args;} ap_link;
static _Thread_local ap_link *current_ap;
static int ap_read(U pc,U address,unsigned n,U *value) {
 ap_link*l=current_ap;
 if(!l->bus||!l->bus->read||!l->bus->read(l->bus->opaque,pc,address,n,value)) {
  l->r->status=1;l->r->stop=pc;l->r->missing=address;l->r->width=n;return 1;
 }
 l->r->reads++;return 0;
}
static int ap_write(U pc,U address,unsigned n,U value) {
 ap_link*l=current_ap;
 if(!l->bus||!l->bus->write||!l->bus->write(l->bus->opaque,pc,address,n,value)) {
  l->r->status=2;l->r->stop=pc;l->r->missing=address;l->r->width=n;return 1;
 }
 l->r->writes++;return 0;
}
static int metadata_read(U address,unsigned n,U *v) {
 U off=address-current_ap->args,pc;
 if(off>=8&&off<=0x50&&n==8)pc=K_(87268bc)+((off-8)/16)*0x14;
 else switch(off){case 0:pc=K_(8726948);break;case 0x58:pc=K_(872691c);break;
 case 0x60:case 0x68:pc=K_(872692c);break;case 0x70:pc=K_(872693c);break;
 case 0x78:case 0x80:pc=K_(8726958);break;case 0x88:pc=K_(8726968);break;
 default:return 1;}
 return ap_read(pc,address,n,v);
}
static int metadata_write(U address,unsigned n,U value) {
 U off=address-K_(7ad6470),pc;
 if(address>=K_(7ad6470)&&address<=K_(7ad64b8)&&n==8)
  pc=K_(87268c0)+(off/16)*0x14+((off%16)?8:0);
 else switch(address-K_(7ad6400)){
 case 0x68:pc=K_(8726980);break;case 0xc0:pc=K_(8726924);break;
 case 0xc8:pc=K_(8726930);break;case 0xd0:pc=K_(8726938);break;
 case 0xd8:pc=K_(8726944);break;case 0xe0:pc=K_(872695c);break;
 case 0xe8:pc=K_(8726964);break;case 0xf0:pc=K_(8726970);break;
 default:return 1;}
 return ap_write(pc,address,n,value);
}
#define AP_TRY(x) do{if((x))goto done;}while(0)
#define AP_TAKE(v) do{r->status=(v).status;r->stop=(v).stop;r->missing=(v).missing;r->width=(v).width;if(r->status||!(v).returned)goto done;}while(0)
int owned_page_ap_reference(const mapper_bus *bus,U args,U page,U ppnum,
 U array_lo,U array_hi,const mapper_word ins[31],U sp,U ret,unsigned profile,
 service_table_invoke_fn invoke,void *opaque,owned_page_ap_result*r) {
 if(!r)return 4;
 memset(r,0,sizeof(*r));ap_link link={bus,r,args},*previous=current_ap;current_ap=&link;
 API api={metadata_read,metadata_write};r->stage=1;
 if(shared_metadata_init(&api,args,&r->metadata_status)){if(!r->status)r->status=4;goto done;}
 if(r->metadata_status){r->status=4;r->stop=K_(8726988);goto done;}
 r->metadata_initialized=1;r->stage=2;U q0[2],q1[2];
 AP_TRY(ap_write(K_(810680c),page,8,0));AP_TRY(ap_write(K_(810680c),page+8,8,0));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_read(K_(8106814),K_(700eae0)+i*8,8,&q0[i]));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_read(K_(810681c),K_(700e780)+i*8,8,&q1[i]));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_write(K_(8106820),sp+0x40+i*8,8,q1[i]));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_write(K_(8106820),sp+0x50+i*8,8,q0[i]));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_write(K_(8106824),page+0x10+i*8,8,q1[i]));
 for(unsigned i=0;i<2;i++)AP_TRY(ap_write(K_(8106824),page+0x20+i*8,8,q0[i]));
 if(page<array_lo||page>=array_hi)AP_TRY(ap_write(K_(8106838),page+0x30,4,(uint32_t)ppnum));
 r->initialized=1;r->stage=3;
 upl_object_lock_reference(bus,K_(80e9f58),ins[1],ret,profile,invoke,opaque,&r->lock);AP_TAKE(r->lock);
 r->stage=4;vm_page_insert_reference(bus,ins,sp,ret,profile,invoke,opaque,&r->insert);AP_TAKE(r->insert);
 r->stage=5;vm_page_free_reference(bus,page,1,ret,profile,invoke,opaque,&r->free_page);AP_TAKE(r->free_page);
 r->stage=6;upl_object_unlock_reference(bus,ins[1]+8,ret,profile,invoke,opaque,&r->unlock);AP_TAKE(r->unlock);
 r->stage=7;vm_page_grab_reference(bus,0,ret,profile,invoke,opaque,&r->grab);AP_TAKE(r->grab);
 r->value=r->grab.value;r->stop=ret;r->returned=1;
done:current_ap=previous;return(int)r->status;
}
