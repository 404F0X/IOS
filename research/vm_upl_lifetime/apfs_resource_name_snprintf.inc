/* Exact 21G93 snprintf wrapper; included inside the existing Machine switch.
 * The common outer loop adds four only when the case does not continue.
 */
case 0xfffffe0008497994ULL: s->x[30]=archop(s,0xd503237fU,s->x[30],s->sp);break;
case 0xfffffe0008497998ULL: s->sp-=0x30;break;
case 0xfffffe000849799cULL: store(s,s->sp+0x20,s->x[29],8);store(s,s->sp+0x28,s->x[30],8);break;
case 0xfffffe00084979a0ULL: s->x[29]=s->sp+0x20;break;
case 0xfffffe00084979a4ULL: s->x[8]=s->x[29]+0x10;break;
case 0xfffffe00084979a8ULL: store(s,s->sp+8,s->x[8],8);store(s,s->sp+0x10,s->x[0],8);break;
case 0xfffffe00084979acULL: store(s,s->sp+0x18,s->x[1],8);break;
case 0xfffffe00084979b0ULL: s->x[16]=0xfffffe0008497000ULL;break;
case 0xfffffe00084979b4ULL: s->x[16]+=0x9f8;break;
case 0xfffffe00084979b8ULL: s->x[17]=0xae56;break;
case 0xfffffe00084979bcULL: s->x[16]=archop(s,0xdac10230U,s->x[16],s->x[17]);break;
case 0xfffffe00084979c0ULL: s->x[1]=s->x[29]+0x10;break;
case 0xfffffe00084979c4ULL: s->x[3]=s->sp+0x10;break;
case 0xfffffe00084979c8ULL: s->x[0]=s->x[2];break;
case 0xfffffe00084979ccULL: s->x[2]=s->x[16];break;
case 0xfffffe00084979d0ULL: s->x[4]=10;break;
case 0xfffffe00084979d4ULL: s->x[5]=0;break;
case 0xfffffe00084979d8ULL: s->x[30]=s->pc+4;s->pc=0xfffffe0008036178ULL;continue;
case 0xfffffe00084979dcULL: s->x[8]=load(s,s->sp+0x18,8);break;
case 0xfffffe00084979e0ULL: if(!s->x[8]){s->pc=0xfffffe00084979ecULL;continue;}break;
case 0xfffffe00084979e4ULL: s->x[8]=load(s,s->sp+0x10,8);break;
case 0xfffffe00084979e8ULL: store(s,s->x[8],0,1);break;
case 0xfffffe00084979ecULL: s->x[29]=load(s,s->sp+0x20,8);s->x[30]=load(s,s->sp+0x28,8);break;
case 0xfffffe00084979f0ULL: s->sp+=0x30;break;
case 0xfffffe00084979f4ULL: s->pc=archop(s,0xd65f0fffU,s->x[30],s->sp);continue;
