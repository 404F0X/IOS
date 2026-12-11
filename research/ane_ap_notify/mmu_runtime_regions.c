/* Independent semantic model: nine interval buckets, circular extent lists,
 * existing 40-byte-node inventory, and serial CAS ownership transitions.
 * The callbacks access only the caller's retained virtual-memory component. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef U (*read_fn)(U,unsigned);
typedef void (*write_fn)(U,U,unsigned);
typedef struct { U x[31],sp,nzcv,pc,el,spsel,daif;read_fn rd;write_fn wr;int error; } cpu;
static U load(cpu*s,U a){return s->rd(a,8);}
static U word(cpu*s,U a){return s->rd(a,4);}
static void store(cpu*s,U a,U v){s->wr(a,v,8);}
static void pair(cpu*s,U a,U x,U y){store(s,a,x);store(s,a+8,y);}
static void pop_pair(cpu*s,U a,unsigned x,unsigned y){U l=load(s,a),r=load(s,a+8);s->x[x]=l;s->x[y]=r;}
static void compare(cpu*s,U a,U b,unsigned bits){
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;
    a&=mask;b&=mask;U d=(a-b)&mask,sign=UINT64_C(1)<<(bits-1);
    s->nzcv=((d&sign)?8:0)|(d==0?4:0)|(a>=b?2:0)|((((a^b)&(a^d))&sign)?1:0);
}
static void test(cpu*s,U value,unsigned bits){U sign=UINT64_C(1)<<(bits-1);s->nzcv=(value==0?4:0)|((value&sign)?8:0);}
static void save(cpu*s,unsigned bytes,unsigned highest,unsigned pairs){
    s->sp-=bytes;
    for(unsigned j=0;j<pairs;j++)pair(s,s->sp+16*j,s->x[highest-2*j],s->x[highest-2*j-1]);
    pair(s,s->sp+bytes-16,s->x[29],s->x[30]);s->x[29]=s->sp+bytes-16;
}
static void finish_region(cpu*s){
    pop_pair(s,s->sp+64,29,30);s->x[0]=(uint32_t)s->x[19];
    pop_pair(s,s->sp+48,20,19);pop_pair(s,s->sp+32,22,21);
    pop_pair(s,s->sp+16,24,23);pop_pair(s,s->sp,26,25);s->sp+=80;s->pc=s->x[30];
}
static void current_cpu(cpu*s){
    s->x[8]=s->el;test(s,s->x[8]&12,64);
    if(!(s->x[8]&12)){s->error=1;return;}
    s->x[8]=s->spsel;test(s,s->x[8]&1,64);s->x[0]=(s->nzcv&4)?1:0;
}
static void recursive_init(cpu*s){
    s->sp-=320;
    pair(s,s->sp+240,s->x[28],s->x[27]);pair(s,s->sp+256,s->x[24],s->x[23]);
    pair(s,s->sp+272,s->x[22],s->x[21]);pair(s,s->sp+288,s->x[20],s->x[19]);
    pair(s,s->sp+304,s->x[29],s->x[30]);s->x[29]=s->sp+304;
    s->x[19]=UINT64_C(0x50a000);s->x[8]=load(s,UINT64_C(0xd9cb0));store(s,s->x[29]-72,s->x[8]);
    s->x[8]=(uint32_t)(word(s,UINT64_C(0x50aae0))-1);compare(s,s->x[8],2,32);
    if(s->x[8]>=2){s->error=2;return;}
    s->x[0]=0;s->x[8]=load(s,s->x[29]-72);s->x[9]=load(s,UINT64_C(0xd9cb0));compare(s,s->x[9],s->x[8],64);
    if(s->x[9]!=s->x[8]){s->error=3;return;}
    pop_pair(s,s->sp+304,29,30);pop_pair(s,s->sp+288,20,19);pop_pair(s,s->sp+272,22,21);
    pop_pair(s,s->sp+256,24,23);pop_pair(s,s->sp+240,28,27);s->sp+=320;
}
static void valid_page(cpu*s){
    s->sp-=16;pair(s,s->sp,s->x[29],s->x[30]);s->x[29]=s->sp;s->x[1]=1;s->x[30]=UINT64_C(0x9d278);
    s->x[8]=UINT64_C(0x50bf08);s->x[9]=load(s,s->x[8]+40);compare(s,s->x[9],s->x[0],64);
    if(s->x[9]<=s->x[0]){
        s->x[10]=load(s,s->x[8]+48);s->x[11]=s->x[1]+s->x[0];s->x[9]+=s->x[10];compare(s,s->x[11],s->x[9],64);
        if(s->x[11]<=s->x[9]){s->x[0]=s->x[8]+24;goto found;}
    }
    s->x[9]=load(s,s->x[8]+88);compare(s,s->x[9],s->x[0],64);
    if(s->x[9]>s->x[0]){s->error=4;return;}
    s->x[10]=load(s,s->x[8]+96);s->x[11]=s->x[1]+s->x[0];s->x[8]+=72;s->x[9]+=s->x[10];
    compare(s,s->x[11],s->x[9],64);s->x[0]=s->x[11]>s->x[9]?0:s->x[8];
found:
    pop_pair(s,s->sp,29,30);s->sp+=16;compare(s,s->x[0],0,64);s->x[0]=s->x[0]!=0;
}
static void lock(cpu*s){
    s->x[8]=load(s,UINT64_C(0xd9e28));s->x[9]=load(s,s->x[0])&3;
    s->x[10]=s->x[9]|s->x[8];s->x[11]=load(s,s->x[0]);
    if(s->x[11]==s->x[9])store(s,s->x[0],s->x[10]);
    compare(s,s->x[11],s->x[9],64);
    if(s->x[11]!=s->x[9]){s->error=5;return;}
    s->x[0]=0;
}
static void unlock(cpu*s){
    if((uint32_t)s->x[1])return;
    s->x[8]=load(s,s->x[0]);s->x[9]=load(s,UINT64_C(0xd9e28));s->x[8]&=2;s->x[9]|=s->x[8];
    s->x[10]=load(s,s->x[0]);if(s->x[10]==s->x[9])store(s,s->x[0],s->x[8]);
    compare(s,s->x[10],s->x[9],64);if(s->x[10]!=s->x[9]){s->error=6;return;}s->x[0]=0;
}
static void node(cpu*s){
    save(s,48,22,2);s->x[9]=UINT64_C(0x50a000);s->x[8]=load(s,UINT64_C(0x50aad0));
    s->x[19]=s->x[2];s->x[20]=s->x[1];s->x[21]=s->x[0];
    if(!s->x[8]){s->error=7;return;} /* native allocator dependency retained */
    s->x[10]=load(s,s->x[8]+24);store(s,UINT64_C(0x50aad0),s->x[10]);
    s->x[9]=(s->x[19]&UINT64_C(0xf0000000))|(s->x[20]&UINT64_C(0xfffffff));
    pair(s,s->x[8],s->x[21],s->x[9]);pair(s,s->x[8]+24,0,0);
    pop_pair(s,s->sp+32,29,30);s->x[0]=s->x[8];pop_pair(s,s->sp+16,20,19);pop_pair(s,s->sp,22,21);s->sp+=48;
}
static void locked_region(cpu*s){
    s->x[0]=UINT64_C(0x50aad8);s->x[30]=UINT64_C(0x9d5ac);lock(s);if(s->error)return;
    s->x[19]=(uint32_t)s->x[0];s->x[8]=UINT64_C(0x90000000);test(s,(uint32_t)(s->x[0]&s->x[8]),32);
    s->x[24]=UINT64_C(0x50bfb0);s->x[25]=(uint32_t)s->x[23];s->x[9]=0;s->x[8]=s->x[24]+s->x[25]*32;
    while(s->x[9]!=9){
        compare(s,s->x[9],9,64);s->x[10]=s->x[24]+s->x[9]*32;s->x[11]=load(s,s->x[10]+8);
        compare(s,s->x[26],s->x[11],64);
        if(s->x[26]>s->x[11]){
            s->x[10]=load(s,s->x[10]+16)+s->x[11];compare(s,s->x[10],s->x[22],64);
            if(s->x[10]>s->x[22]){
                s->x[10]=s->x[24]+s->x[9]*32;s->x[10]=load(s,s->x[10]+24);
                if(s->x[10]){
                    s->x[11]=s->x[10];
                    do{
                        s->x[12]=load(s,s->x[11]);compare(s,s->x[26],s->x[12],64);
                        if(s->x[26]>s->x[12]){
                            s->x[13]=load(s,s->x[11]+8);s->x[12]+=s->x[13];compare(s,s->x[12],s->x[22],64);
                            if(s->x[12]>s->x[22]){s->error=8;return;}
                        }
                        s->x[11]=load(s,s->x[11]+24);compare(s,s->x[11],s->x[10],64);
                    }while(s->x[11]!=s->x[10]);
                }
            }
        }
        ++s->x[9];
    }
    compare(s,s->x[9],9,64);s->x[9]=s->x[24]+s->x[25]*32;s->x[26]=s->x[9]+24;s->x[10]=load(s,s->x[26]);
    if(s->x[10]){
        s->x[0]=s->x[22];s->x[1]=s->x[21];s->x[2]=s->x[20];s->x[30]=UINT64_C(0x9d664);node(s);if(s->error)return;
        s->x[11]=load(s,s->x[26]);s->x[8]=load(s,s->x[0]);s->x[9]=load(s,s->x[0]+8);s->x[12]=s->x[11];
        for(;;){
            s->x[10]=s->x[12];s->x[12]=load(s,s->x[12]);compare(s,s->x[8],s->x[12],64);
            if(s->x[8]<s->x[12]){
                s->x[11]=load(s,s->x[10]+32);store(s,s->x[0]+24,s->x[10]);store(s,s->x[0]+32,s->x[11]);
                store(s,s->x[10]+32,s->x[0]);s->x[11]=load(s,s->x[0]+32)+24;break;
            }
            s->x[12]=load(s,s->x[10]+24);compare(s,s->x[12],s->x[11],64);
            if(s->x[12]==s->x[11]){
                store(s,s->x[0]+24,s->x[11]);store(s,s->x[10]+24,s->x[0]);s->x[11]=load(s,s->x[0]+24);
                store(s,s->x[0]+32,s->x[10]);s->x[11]+=32;break;
            }
        }
        s->x[13]=s->x[24]+s->x[25]*32;store(s,s->x[11],s->x[0]);s->x[13]+=8;s->x[12]=load(s,s->x[13]);
        s->x[10]=s->x[13]+8;s->x[14]=load(s,s->x[10]);s->x[11]=s->x[14]+s->x[12];compare(s,s->x[8],s->x[12],64);
        if(s->x[8]<s->x[12])store(s,s->x[13],s->x[8]);
        else{
            s->x[8]+=s->x[9];compare(s,s->x[8],s->x[11],64);if(s->x[8]>s->x[11])s->x[11]=s->x[8];s->x[8]=s->x[12];
        }
        s->x[21]=0;s->x[8]=s->x[11]-s->x[8];store(s,s->x[10],s->x[8]);
    }else{
        s->x[10]=(uint32_t)(s->x[23]-5);s->x[11]=(uint32_t)s->x[23]|UINT64_C(0x80000000);compare(s,s->x[10],2,32);
        s->x[0]=s->x[22];s->x[1]=s->x[21];s->x[10]=s->x[10]<2?s->x[11]:(uint32_t)s->x[23];s->x[2]=UINT64_C(0x80000000);
        s->wr(s->x[8],s->x[10],4);pair(s,s->x[9]+8,s->x[22],s->x[21]);s->x[30]=UINT64_C(0x9d6cc);node(s);if(s->error)return;
        s->x[8]=load(s,s->x[0]+8);s->x[9]=s->x[20]&UINT64_C(0xf0000000);s->x[21]=0;
        s->x[9]=(s->x[9]&~UINT64_C(0xfffffff))|(s->x[8]&UINT64_C(0xfffffff));store(s,s->x[26],s->x[0]);
        pair(s,s->x[0]+24,s->x[0],s->x[0]);store(s,s->x[0]+8,s->x[9]);
    }
    s->x[0]=UINT64_C(0x50aad8);s->x[1]=(uint32_t)s->x[19];s->x[30]=UINT64_C(0x9d758);unlock(s);if(s->error)return;
    s->x[19]=(uint32_t)s->x[21];finish_region(s);
}
static void new_region(cpu*s){
    save(s,80,26,4);s->x[20]=s->x[3];s->x[21]=s->x[2];s->x[22]=s->x[1];s->x[23]=(uint32_t)s->x[0];
    s->x[30]=UINT64_C(0x9d54c);recursive_init(s);if(s->error)return;
    compare(s,s->x[23],8,32);if(s->x[23]>8){s->error=9;return;}
    s->x[0]=s->x[22];s->x[30]=UINT64_C(0x9d560);valid_page(s);if(s->error||!s->x[0]){s->error=10;return;}
    s->x[26]=s->x[21]+s->x[22];s->x[0]=s->x[26]-1;s->x[30]=UINT64_C(0x9d570);valid_page(s);if(s->error||!s->x[0]){s->error=11;return;}
    s->x[30]=UINT64_C(0x9d578);current_cpu(s);if(s->error)return;
    if(!s->x[0]){s->error=12;return;}
    s->x[8]=s->daif;if(!(s->x[8]&128)){s->error=13;return;}locked_region(s);
}
static void remaining_regions(cpu*s){
    s->x[8]=s->daif;if(!(s->x[8]&128)){s->error=14;return;}locked_region(s);if(s->error)return;
    for(unsigned limit=0;limit<1000;limit++){
        s->x[9]=load(s,s->x[21]);s->x[23]=(uint32_t)(s->x[23]+1);s->x[8]=(uint32_t)s->x[23]*(uint32_t)s->x[24]+s->x[9];
        s->x[8]=load(s,s->x[8]+8);
        if(!s->x[8]){s->x[10]=s->x[23]*s->x[24]+s->x[9];s->x[10]=load(s,s->x[10]+16);if(!s->x[10])goto complete;}
        s->x[10]=(uint32_t)(word(s,s->x[19])-1);compare(s,s->x[10],s->x[23],32);if(s->x[10]<s->x[23]){s->error=15;return;}
        s->x[9]+=s->x[23]*s->x[24];s->x[1]=s->x[8]>>s->x[20];s->x[10]=load(s,s->x[9]+16);s->x[8]=~s->x[8];
        s->x[0]=word(s,s->x[9]);s->x[3]=UINT64_C(0x80000000);s->x[8]+=s->x[10];s->x[8]+=s->x[22];
        s->x[2]=s->x[8]>>s->x[20];s->x[30]=UINT64_C(0x9dc00);new_region(s);if(s->error)return;
    }
    s->error=16;return;
complete:
    s->x[0]=0;pop_pair(s,s->sp+48,29,30);s->pc=UINT64_C(0xa5028);
}
static void after_regions(cpu*s){
    s->x[9]=UINT64_C(0x50bfb0);s->x[8]=0;s->x[11]=UINT64_C(0xfffffffffffffff8);s->x[10]=s->x[9]+48;
    while(s->x[8]!=8){
        compare(s,s->x[8],8,64);s->x[13]=s->x[9]+s->x[8]*32;s->x[12]=load(s,s->x[13]+16);
        if(s->x[12]){
            s->x[15]=s->x[10];s->x[14]=s->x[11];s->x[13]+=8;
            while(s->x[14]){
                s->x[17]=load(s,s->x[15]);
                if(s->x[17]){
                    s->x[16]=load(s,s->x[13]);s->x[0]=load(s,s->x[15]-8);s->x[1]=s->x[16]+s->x[12];s->x[17]+=s->x[0];
                    compare(s,s->x[1],s->x[0],64);if(s->x[1]>s->x[0])compare(s,s->x[1],s->x[17],64);else s->nzcv=2;
                    if(!(s->nzcv&2)){s->error=17;return;}
                    compare(s,s->x[16],s->x[0],64);if(s->x[16]>=s->x[0])compare(s,s->x[16],s->x[17],64);else s->nzcv=2;
                    if(!(s->nzcv&2)){s->error=18;return;}
                }
                ++s->x[14];s->x[15]+=32;
            }
        }
        ++s->x[8];++s->x[11];s->x[10]+=32;
    }
    compare(s,s->x[8],8,64);s->x[22]=UINT64_C(0xd9900);s->x[8]=load(s,s->x[22]);if(!s->x[8]){s->error=19;return;}
    s->x[21]=word(s,s->x[21]);s->x[20]=word(s,s->x[20]);s->x[8]=0;s->x[23]=(uint32_t)(s->x[21]-1);
    s->x[10]=load(s,s->x[22]);s->x[9]=load(s,s->x[10]);if(!s->x[9]){s->error=20;return;}
    s->x[24]=0;s->x[13]=~s->x[9];s->x[8]=s->x[10];s->x[1]=s->x[9]>>s->x[20];
    s->x[10]=load(s,s->x[8]+8);s->x[11]=load(s,s->x[8]+16);s->x[3]=word(s,s->x[8]+24);s->x[11]+=s->x[13];
    s->x[12]=(uint32_t)s->x[23]&(uint32_t)s->x[10];s->x[11]+=s->x[21];s->x[0]=s->x[10]>>s->x[20];
    s->x[11]+=s->x[12];s->x[2]=s->x[11]>>s->x[20];s->x[30]=UINT64_C(0x9da28);s->pc=UINT64_C(0x95e20);
}

int rtkit_regions_reference(unsigned phase,const U initial[31],U sp,U nzcv,
    U current_el,U spsel,U daif,read_fn rd,write_fn wr,U output[34])
{
    cpu s;memset(&s,0,sizeof(s));memcpy(s.x,initial,31*sizeof(U));s.sp=sp;s.nzcv=nzcv;s.el=current_el;s.spsel=spsel;s.daif=daif;s.rd=rd;s.wr=wr;
    if(phase==0){current_cpu(&s);if(!s.x[0])return -21;s.pc=UINT64_C(0x9d57c);}
    else if(phase==1)remaining_regions(&s);
    else if(phase==2){pop_pair(&s,s.sp+32,20,19);pop_pair(&s,s.sp+16,22,21);pop_pair(&s,s.sp,24,23);s.sp+=64;s.pc=s.x[30];}
    else if(phase==3)after_regions(&s);
    else return -22;
    memcpy(output,s.x,31*sizeof(U));output[31]=s.sp;output[32]=s.nzcv;output[33]=s.pc;
    return s.error?-s.error:0;
}
