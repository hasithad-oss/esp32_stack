/*
 * ed25519_impl.c -- Self-contained Ed25519 for ESP32.
 * Python-verified. Key fixes vs previous versions:
 *   (1) fe_tobytes: signed-carry normalisation before canonical reduction.
 *   (2) fe_invert: correct libsodium z^(p-2) addition chain.
 *   (3) ge_scalarmult: uses ge_add(r,r) instead of ge_dbl to avoid
 *       the identity-point corner case that corrupted the ladder.
 */
#include "ed25519_impl.h"
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

typedef int32_t  i32;
typedef int64_t  i64;
typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef i32 fe[10];


/* ================================================================
 *  Field element helpers
 * ================================================================ */

/* =========================================================================
 * fe_from_bytes -- unpack a 32-byte little-endian value into a field element
 * ========================================================================= */
static void fe_from_bytes(fe h, const u8 *s)
{
    u8 b[32]; memcpy(b,s,32); b[31]&=0x7f;
#define L4(i) ((u32)b[i]|((u32)b[i+1]<<8)|((u32)b[i+2]<<16)|((u32)b[i+3]<<24))
    h[0]=(i32)( L4(0)       &0x3ffffff);
    h[1]=(i32)((L4(3) >>2)  &0x1ffffff);
    h[2]=(i32)((L4(6) >>3)  &0x3ffffff);
    h[3]=(i32)((L4(9) >>5)  &0x1ffffff);
    h[4]=(i32)((L4(12)>>6)  &0x3ffffff);
    h[5]=(i32)( L4(16)      &0x1ffffff);
    h[6]=(i32)((L4(19)>>1)  &0x3ffffff);
    h[7]=(i32)((L4(22)>>3)  &0x1ffffff);
    h[8]=(i32)((L4(25)>>4)  &0x3ffffff);
    h[9]=(i32)((L4(28)>>6)  &0x1ffffff);
#undef L4
}

/* =========================================================================
 * fe_to_bytes -- reduce a field element mod p and pack it into 32 LE bytes
 * ========================================================================= */
static void fe_to_bytes(u8 *s, const fe h)
{
    i32 t[10]; memcpy(t,h,40);
    i32 c;
    /* signed-carry normalisation (2 passes handles negative limbs) */
    for(int p=0;p<2;p++){
        c=(t[9]+(1<<24))>>25;t[9]-=c<<25;t[0]+=c*19;
        c=(t[0]+(1<<25))>>26;t[0]-=c<<26;t[1]+=c;
        c=(t[1]+(1<<24))>>25;t[1]-=c<<25;t[2]+=c;
        c=(t[2]+(1<<25))>>26;t[2]-=c<<26;t[3]+=c;
        c=(t[3]+(1<<24))>>25;t[3]-=c<<25;t[4]+=c;
        c=(t[4]+(1<<25))>>26;t[4]-=c<<26;t[5]+=c;
        c=(t[5]+(1<<24))>>25;t[5]-=c<<25;t[6]+=c;
        c=(t[6]+(1<<25))>>26;t[6]-=c<<26;t[7]+=c;
        c=(t[7]+(1<<24))>>25;t[7]-=c<<25;t[8]+=c;
        c=(t[8]+(1<<25))>>26;t[8]-=c<<26;t[9]+=c;
    }
    /* canonical reduction */
    i32 q=(19*t[9]+(1<<24))>>25;
    q=(t[0]+q)>>26;q=(t[1]+q)>>25;q=(t[2]+q)>>26;q=(t[3]+q)>>25;
    q=(t[4]+q)>>26;q=(t[5]+q)>>25;q=(t[6]+q)>>26;q=(t[7]+q)>>25;
    q=(t[8]+q)>>26;q=(t[9]+q)>>25;
    t[0]+=19*q;
    c=t[0]>>26;t[0]&=0x3ffffff;t[1]+=c;
    c=t[1]>>25;t[1]&=0x1ffffff;t[2]+=c;
    c=t[2]>>26;t[2]&=0x3ffffff;t[3]+=c;
    c=t[3]>>25;t[3]&=0x1ffffff;t[4]+=c;
    c=t[4]>>26;t[4]&=0x3ffffff;t[5]+=c;
    c=t[5]>>25;t[5]&=0x1ffffff;t[6]+=c;
    c=t[6]>>26;t[6]&=0x3ffffff;t[7]+=c;
    c=t[7]>>25;t[7]&=0x1ffffff;t[8]+=c;
    c=t[8]>>26;t[8]&=0x3ffffff;t[9]+=c;t[9]&=0x1ffffff;
    /* pack limbs into LE bytes */
    u8 buf[32]={0};
    buf[0] =(u8)t[0];    buf[1] =(u8)(t[0]>>8); buf[2]=(u8)(t[0]>>16); buf[3]=(u8)(t[0]>>24);
    buf[3]|=(u8)((u32)t[1]<<2);
    buf[4] =(u8)((u32)t[1]>>6);  buf[5]=(u8)((u32)t[1]>>14); buf[6]=(u8)((u32)t[1]>>22);
    buf[6]|=(u8)((u32)t[2]<<3);
    buf[7] =(u8)((u32)t[2]>>5);  buf[8]=(u8)((u32)t[2]>>13); buf[9]=(u8)((u32)t[2]>>21);
    buf[9]|=(u8)((u32)t[3]<<5);
    buf[10]=(u8)((u32)t[3]>>3);  buf[11]=(u8)((u32)t[3]>>11);buf[12]=(u8)((u32)t[3]>>19);
    buf[12]|=(u8)((u32)t[4]<<6);
    buf[13]=(u8)((u32)t[4]>>2);  buf[14]=(u8)((u32)t[4]>>10);buf[15]=(u8)((u32)t[4]>>18);
    buf[16]=(u8)t[5];             buf[17]=(u8)((u32)t[5]>>8); buf[18]=(u8)((u32)t[5]>>16);buf[19]=(u8)((u32)t[5]>>24);
    buf[19]|=(u8)((u32)t[6]<<1);
    buf[20]=(u8)((u32)t[6]>>7);  buf[21]=(u8)((u32)t[6]>>15);buf[22]=(u8)((u32)t[6]>>23);
    buf[22]|=(u8)((u32)t[7]<<3);
    buf[23]=(u8)((u32)t[7]>>5);  buf[24]=(u8)((u32)t[7]>>13);buf[25]=(u8)((u32)t[7]>>21);
    buf[25]|=(u8)((u32)t[8]<<4);
    buf[26]=(u8)((u32)t[8]>>4);  buf[27]=(u8)((u32)t[8]>>12);buf[28]=(u8)((u32)t[8]>>20);
    buf[28]|=(u8)((u32)t[9]<<6);
    buf[29]=(u8)((u32)t[9]>>2);  buf[30]=(u8)((u32)t[9]>>10);buf[31]=(u8)((u32)t[9]>>18);
    memcpy(s,buf,32);
}

/* =========================================================================
 * fe_isneg -- return 1 if the field element is negative (low bit of encoding)
 * ========================================================================= */
static int fe_isneg (const fe f){u8 s[32];fe_to_bytes(s,f);return s[0]&1;}
/* =========================================================================
 * fe_iszero -- return 1 if the field element is zero mod p
 * ========================================================================= */
static int fe_iszero(const fe f){u8 s[32];fe_to_bytes(s,f);u8 r=0;for(int i=0;i<32;i++)r|=s[i];return r==0;}

/* =========================================================================
 * fe_mul -- field element multiplication h = f*g mod (2^255 - 19)
 * ========================================================================= */
static __attribute__((optimize("O0"))) void fe_mul(fe h,const fe f,const fe g)
{
    i32 f0=f[0],f1=f[1],f2=f[2],f3=f[3],f4=f[4],f5=f[5],f6=f[6],f7=f[7],f8=f[8],f9=f[9];
    i32 g0=g[0],g1=g[1],g2=g[2],g3=g[3],g4=g[4],g5=g[5],g6=g[6],g7=g[7],g8=g[8],g9=g[9];
    i32 g1_19=19*g1,g2_19=19*g2,g3_19=19*g3,g4_19=19*g4,g5_19=19*g5;
    i32 g6_19=19*g6,g7_19=19*g7,g8_19=19*g8,g9_19=19*g9;
    i32 f1_2=2*f1,f3_2=2*f3,f5_2=2*f5,f7_2=2*f7,f9_2=2*f9;
    i64 h0,h1,h2,h3,h4,h5,h6,h7,h8,h9;
    h0=(i64)f0*g0+(i64)f1_2*g9_19+(i64)f2*g8_19+(i64)f3_2*g7_19+(i64)f4*g6_19+(i64)f5_2*g5_19+(i64)f6*g4_19+(i64)f7_2*g3_19+(i64)f8*g2_19+(i64)f9_2*g1_19;
    h1=(i64)f0*g1+(i64)f1*g0+(i64)f2*g9_19+(i64)f3*g8_19+(i64)f4*g7_19+(i64)f5*g6_19+(i64)f6*g5_19+(i64)f7*g4_19+(i64)f8*g3_19+(i64)f9*g2_19;
    h2=(i64)f0*g2+(i64)f1_2*g1+(i64)f2*g0+(i64)f3_2*g9_19+(i64)f4*g8_19+(i64)f5_2*g7_19+(i64)f6*g6_19+(i64)f7_2*g5_19+(i64)f8*g4_19+(i64)f9_2*g3_19;
    h3=(i64)f0*g3+(i64)f1*g2+(i64)f2*g1+(i64)f3*g0+(i64)f4*g9_19+(i64)f5*g8_19+(i64)f6*g7_19+(i64)f7*g6_19+(i64)f8*g5_19+(i64)f9*g4_19;
    h4=(i64)f0*g4+(i64)f1_2*g3+(i64)f2*g2+(i64)f3_2*g1+(i64)f4*g0+(i64)f5_2*g9_19+(i64)f6*g8_19+(i64)f7_2*g7_19+(i64)f8*g6_19+(i64)f9_2*g5_19;
    h5=(i64)f0*g5+(i64)f1*g4+(i64)f2*g3+(i64)f3*g2+(i64)f4*g1+(i64)f5*g0+(i64)f6*g9_19+(i64)f7*g8_19+(i64)f8*g7_19+(i64)f9*g6_19;
    h6=(i64)f0*g6+(i64)f1_2*g5+(i64)f2*g4+(i64)f3_2*g3+(i64)f4*g2+(i64)f5_2*g1+(i64)f6*g0+(i64)f7_2*g9_19+(i64)f8*g8_19+(i64)f9_2*g7_19;
    h7=(i64)f0*g7+(i64)f1*g6+(i64)f2*g5+(i64)f3*g4+(i64)f4*g3+(i64)f5*g2+(i64)f6*g1+(i64)f7*g0+(i64)f8*g9_19+(i64)f9*g8_19;
    h8=(i64)f0*g8+(i64)f1_2*g7+(i64)f2*g6+(i64)f3_2*g5+(i64)f4*g4+(i64)f5_2*g3+(i64)f6*g2+(i64)f7_2*g1+(i64)f8*g0+(i64)f9_2*g9_19;
    h9=(i64)f0*g9+(i64)f1*g8+(i64)f2*g7+(i64)f3*g6+(i64)f4*g5+(i64)f5*g4+(i64)f6*g3+(i64)f7*g2+(i64)f8*g1+(i64)f9*g0;
    i64 c;
    for(int p=0;p<2;p++){
        c=(h9+(1<<24))>>25;h9-=c<<25;h0+=c*19;
        c=(h0+(1<<25))>>26;h0-=c<<26;h1+=c;
        c=(h1+(1<<24))>>25;h1-=c<<25;h2+=c;
        c=(h2+(1<<25))>>26;h2-=c<<26;h3+=c;
        c=(h3+(1<<24))>>25;h3-=c<<25;h4+=c;
        c=(h4+(1<<25))>>26;h4-=c<<26;h5+=c;
        c=(h5+(1<<24))>>25;h5-=c<<25;h6+=c;
        c=(h6+(1<<25))>>26;h6-=c<<26;h7+=c;
        c=(h7+(1<<24))>>25;h7-=c<<25;h8+=c;
        c=(h8+(1<<25))>>26;h8-=c<<26;h9+=c;
    }
    h[0]=(i32)h0;h[1]=(i32)h1;h[2]=(i32)h2;h[3]=(i32)h3;h[4]=(i32)h4;
    h[5]=(i32)h5;h[6]=(i32)h6;h[7]=(i32)h7;h[8]=(i32)h8;h[9]=(i32)h9;
}

/* =========================================================================
 * fe_sq -- field element squaring h = f^2 mod p
 * ========================================================================= */
static void fe_sq (fe h,const fe f){fe_mul(h,f,f);}
/* =========================================================================
 * fe_add -- field element addition h = f + g (limb-wise, unreduced)
 * ========================================================================= */
static void fe_add(fe h,const fe f,const fe g){for(int i=0;i<10;i++)h[i]=f[i]+g[i];}
/* =========================================================================
 * fe_sub -- field element subtraction h = f - g (limb-wise, unreduced)
 * ========================================================================= */
static void fe_sub(fe h,const fe f,const fe g){for(int i=0;i<10;i++)h[i]=f[i]-g[i];}
/* =========================================================================
 * fe_neg -- field element negation h = -f (limb-wise)
 * ========================================================================= */
static void fe_neg(fe h,const fe f)           {for(int i=0;i<10;i++)h[i]=-f[i];}

/* =========================================================================
 * fe_invert -- field element inversion out = z^(-1) = z^(p-2) mod p
 * ========================================================================= */
static void fe_invert(fe out,const fe z)
{
    fe t0,t1,t2,t3;
    fe_sq(t0,z); fe_sq(t1,t0);fe_sq(t1,t1);fe_mul(t1,z,t1);
    fe_mul(t0,t0,t1);
    fe_sq(t2,t0);fe_mul(t1,t1,t2);
    fe_sq(t2,t1);for(int i=1;i<5;i++) fe_sq(t2,t2); fe_mul(t1,t2,t1);
    vTaskDelay(0);
    fe_sq(t2,t1);for(int i=1;i<10;i++)fe_sq(t2,t2); fe_mul(t2,t2,t1);
    fe_sq(t3,t2);for(int i=1;i<20;i++)fe_sq(t3,t3); fe_mul(t2,t3,t2);
    for(int i=0;i<10;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    vTaskDelay(0);
    fe_sq(t2,t1);for(int i=1;i<50;i++) fe_sq(t2,t2); fe_mul(t2,t2,t1);
    vTaskDelay(0);
    fe_sq(t3,t2);for(int i=1;i<100;i++)fe_sq(t3,t3); fe_mul(t2,t3,t2);
    for(int i=0;i<50;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    vTaskDelay(0);
    for(int i=0;i<5;i++)  fe_sq(t1,t1);
    fe_mul(out,t1,t0);
}

/* =========================================================================
 * fe_pow22523 -- compute out = z^((p-5)/8) mod p, used in square-root / decode
 * ========================================================================= */
static void fe_pow22523(fe out,const fe z)
{
    fe t0,t1,t2;
    fe_sq(t0,z);fe_sq(t1,t0);fe_sq(t1,t1);fe_mul(t1,z,t1);
    fe_mul(t0,t0,t1);fe_sq(t0,t0);fe_mul(t0,t1,t0);
    fe_sq(t1,t0);for(int i=1;i<5;i++) fe_sq(t1,t1); fe_mul(t0,t1,t0);
    vTaskDelay(0);
    fe_sq(t1,t0);for(int i=1;i<10;i++)fe_sq(t1,t1); fe_mul(t1,t1,t0);
    fe_sq(t2,t1);for(int i=1;i<20;i++)fe_sq(t2,t2); fe_mul(t1,t2,t1);
    for(int i=0;i<10;i++) fe_sq(t1,t1);
    fe_mul(t0,t1,t0);
    vTaskDelay(0);
    fe_sq(t1,t0);for(int i=1;i<50;i++) fe_sq(t1,t1); fe_mul(t1,t1,t0);
    vTaskDelay(0);
    fe_sq(t2,t1);for(int i=1;i<100;i++)fe_sq(t2,t2); fe_mul(t1,t2,t1);
    for(int i=0;i<50;i++) fe_sq(t1,t1);
    fe_mul(t0,t1,t0);
    vTaskDelay(0);
    fe_sq(t0,t0);fe_sq(t0,t0);
    fe_mul(out,t0,z);
}

/* ================================================================
 *  Extended twisted Edwards: point = (X:Y:Z:T), X=X/Z, Y=Y/Z, T=X*Y/Z
 * ================================================================ */
typedef struct { fe X,Y,Z,T; } ge;

/* 2d = 2*(-121665/121666) mod p */
static const i32 D2[10] = {-21827239,-5839606,-30745221,13898782,229458,15978800,-12551817,-6495438,29715968,9444199};
/* d  = -121665/121666 mod p */
static const i32 ED_D[10]= {-10913610,13857413,-15372611,6949391,114729,-8787816,-6275908,-3247719,-18696448,-12055116};
/* sqrt(-1) mod p */
static const i32 SQRTM1[10]={-32595792,-7943725,9377950,3500415,12389472,-272473,-25146209,-2005654,326686,11406482};
/* Generator G */
static const i32 GX[10]={52811034,25909283,16144682,17082669,27570973,30858332,40966398,8378388,20764389,8758491};
static const i32 GY[10]={40265304,26843545,13421772,20132659,26843545,6710886,53687091,13421772,40265318,26843545};
static const i32 GT[10]={28827043,27438313,39759291,244362,8635006,11264893,19351346,13413597,16611511,27139452};

/* =========================================================================
 * ge_add -- extended twisted Edwards point addition r = p + q
 * ========================================================================= */
static __attribute__((noinline,optimize("O0"))) void ge_add(ge *r,const ge *p,const ge *q)
{
    fe A,B,C,D_,E,F,G,H;
    fe Y1mX1,Y2mX2,Y1pX1,Y2pX2;
    fe_sub(Y1mX1,p->Y,p->X); fe_sub(Y2mX2,q->Y,q->X); fe_mul(A,Y1mX1,Y2mX2);
    fe_add(Y1pX1,p->Y,p->X); fe_add(Y2pX2,q->Y,q->X); fe_mul(B,Y1pX1,Y2pX2);
    {fe d2_; memcpy(d2_,D2,40); fe_mul(C,p->T,q->T); fe_mul(C,C,d2_);}
    fe_mul(D_,p->Z,q->Z); fe_add(D_,D_,D_);
    fe_sub(E,B,A); fe_sub(F,D_,C); fe_add(G,D_,C); fe_add(H,B,A);
    fe_mul(r->X,E,F); fe_mul(r->Y,G,H); fe_mul(r->Z,F,G); fe_mul(r->T,E,H);
}

/* ge_cswap removed: unused after switch to double-and-add */

/* Scalar multiplication: result = sc * B (left-to-right double-and-add).
 * BX,BY,BT are limb arrays for B; Z assumed = 1. Not constant-time. */
static __attribute__((noinline,optimize("O0"))) void ge_scalarmult_base(ge *result, const u8 *sc,
                                const i32 *BX, const i32 *BY, const i32 *BT)
{
    ge B;
    memcpy(B.X,BX,40); memcpy(B.Y,BY,40);
    B.Z[0]=1; memset(B.Z+1,0,36);
    memcpy(B.T,BT,40);
    /* Log B coords after copy to verify memcpy worked */

    /* r = identity */
    ge r; memset(&r,0,sizeof(ge)); r.Y[0]=1; r.Z[0]=1;

    /* Left-to-right: process bits from MSB to LSB.
     * Use ge_add in-place for doubling and conditional add.
     * ge_add is noinline so aliases are handled correctly. */
    for(int i=255;i>=0;i--){
        ge_add(result,&r,&r);  /* double into result (temp storage) */
        r=*result;             /* copy back */
        if((sc[i>>3]>>(i&7))&1){
            ge_add(result,&r,&B);  /* add B into result */
            r=*result;             /* copy back */
        }
        if((i & 15) == 0) vTaskDelay(0); /* yield every 16 bits */
    }
    *result=r;
}


/* Scalar multiplication: result = sc * G (fixed base) */
static __attribute__((noinline,optimize("O0"))) void ge_scalarmult(ge *result, const u8 *sc)
{
    ge_scalarmult_base(result, sc, GX, GY, GT);
}

/* =========================================================================
 * ge_to_bytes -- encode a point to 32 bytes (affine y plus sign bit of x)
 * ========================================================================= */
static void ge_to_bytes(u8 *s,const ge *h)
{
    fe recip,x,y; fe_invert(recip,h->Z);
    fe_mul(x,h->X,recip); fe_mul(y,h->Y,recip);
    fe_to_bytes(s,y); s[31]^=fe_isneg(x)<<7;
}

/* =========================================================================
 * ge_from_bytes -- decode/decompress a 32-byte encoding into a point,
 *                  recovering x from y; returns -1 if not on the curve
 * ========================================================================= */
static int ge_from_bytes(ge *h,const u8 *s)
{
    u8 tmp[32]; memcpy(tmp,s,32); int sign=tmp[31]>>7; tmp[31]&=0x7f;
    fe_from_bytes(h->Y,tmp); h->Z[0]=1;memset(h->Z+1,0,36);
    /* u = y^2 - 1, v = d*y^2 + 1 */
    fe u,v,v2,v3,v7,uv3,uv7;
    fe_sq(u,h->Y); fe_sub(u,u,h->Z);           /* u = y^2-1 */
    {fe ed_d_; memcpy(ed_d_,ED_D,40); fe_sq(v,h->Y); fe_mul(v,v,ed_d_); fe_add(v,v,h->Z);}/* v=dy^2+1*/
    /* X = u*v^3*(u*v^7)^((p-5)/8) */
    fe_sq(v2,v); fe_mul(v3,v2,v);
    fe_sq(v7,v3); fe_mul(v7,v7,v);           /* v7 = v^7 */
    fe_mul(uv3,u,v3); fe_mul(uv7,u,v7);
    fe_pow22523(h->X,uv7); fe_mul(h->X,h->X,uv3); /* X = u*v^3*(u*v^7)^((p-5)/8) */
    /* check: v*X^2 == u  or  v*X^2 == -u */
    fe vxx; fe_sq(vxx,h->X); fe_mul(vxx,vxx,v);
    fe check; fe_sub(check,vxx,u);
    if(!fe_iszero(check)){
        fe_add(check,vxx,u);
        if(!fe_iszero(check)) return -1;
        {fe sm1_; memcpy(sm1_,SQRTM1,40); fe_mul(h->X,h->X,sm1_);}
    }
    if(fe_isneg(h->X)!=sign) fe_neg(h->X,h->X);
    fe_mul(h->T,h->X,h->Y);
    return 0;
}

/* ================================================================
 *  SHA-512 -- delegate to mbedTLS (proven correct, available in ESP-IDF v5.5.4)
 * ================================================================ */
#include "mbedtls/sha512.h"

/* =========================================================================
 * sha512 -- compute the SHA-512 digest of m[0..n) into out (via mbedTLS)
 * ========================================================================= */
static void sha512(u8 *out, const u8 *m, size_t n)
{
    mbedtls_sha512(m, n, out, 0 /* is384=0 means SHA-512 */);
}


/* ================================================================
 *  Scalar arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
 * ================================================================ */

/* sc_reduce64: reduce 64-byte hash to 32-byte scalar mod L */
/* =========================================================================
 * sc_muladd -- scalar multiply-add out = (a*b + c) mod L (32-byte scalars)
 * ========================================================================= */
static void sc_muladd(u8 *out, const u8 *a, const u8 *b, const u8 *c)
{
    /* out = (a*b + c) mod L  where a,b,c are 32-byte little-endian scalars.
     * Uses precomputed pow2mod table to fold product bytes 32..63 into 0..31. */
    static const u8 pow2mod[32][32] = {
    {0x1d,0x95,0x98,0x8d,0x74,0x31,0xec,0xd6,0x70,0xcf,0x7d,0x73,0xf4,0x5b,0xef,0xc6,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0x03,0xb7,0xff,0x4a,0xbd,0xe0,0x31,0x55,0x37,0x2a,0x29,0xaf,0x0f,0x41,0x25,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0x25,0x1e,0xbd,0x93,0x6c,0x26,0xb0,0x1b,0x92,0xd5,0x64,0xca,0xf4,0x76,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x8c,0xdb,0x05,0x43,0xb2,0xa4,0x76,0x76,0x3d,0x11,0x80,0xaf,0x2a,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x4a,0x24,0xb5,0x88,0x30,0x6b,0xd1,0x21,0x79,0x2c,0x65,0xe5,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x93,0xd3,0xfa,0x06,0xf7,0xc5,0x7c,0x5d,0x94,0x11,0x9b,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x42,0x19,0x79,0xcd,0x51,0x71,0xb8,0x78,0x79,0x47,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x88,0x97,0x3f,0x28,0xfd,0xac,0xd3,0x5d,0xaf,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0x06,0x5e,0x9a,0xd3,0x38,0xc8,0xb8,0x93,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0xcc,0xb8,0x45,0x0f,0x54,0xad,0xee,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0x27,0x64,0x81,0x2a,0x39,0xe3,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xd2,0x9f,0x9c,0x0f,0x6f,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0x0e,0xbb,0x81,0x45,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0x29,0xa0,0xb7,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0xff,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0x0e,0xd6,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0xfe,0x0f},
    {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x44,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0xb2,0x0e},
    {0x71,0x62,0x2a,0xa0,0x29,0x21,0x82,0x39,0x95,0xdd,0x4f,0x5e,0x43,0x7f,0x4a,0xb6,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x10,0x02},
    {0x73,0x1f,0xb2,0x2e,0x3a,0x63,0xc2,0x27,0x98,0x5d,0xf2,0x4d,0xab,0x0d,0xc1,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x62,0x00},
    {0x72,0x7b,0x5c,0x84,0x90,0xe7,0xf4,0xb1,0x21,0xeb,0x8f,0x20,0x16,0xd0,0xd3,0x43,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x15,0x02},
    {0x73,0x20,0xcb,0x60,0x1e,0xca,0x88,0x9a,0x10,0xea,0xff,0x8d,0x6d,0xe0,0x11,0x23,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0xd0,0x05},
    {0xe7,0x75,0xd2,0x05,0xcd,0x1d,0x1c,0x8a,0xbc,0x16,0xf6,0xcb,0xac,0xa7,0xdf,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x86,0x00},
    {0x98,0x47,0xc7,0xea,0x32,0xb4,0x8a,0x5b,0xd7,0xd5,0x59,0xde,0xd6,0xdd,0xaf,0x38,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x32,0x06},
    {0x59,0xa3,0x36,0xd4,0xb8,0xdf,0x97,0x7b,0x77,0x30,0x14,0x54,0xc5,0x35,0xa3,0x9d,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x9a,0x02},
    {0x0b,0x68,0x44,0x53,0x9b,0xd9,0xed,0x7c,0x27,0x59,0x88,0xfa,0xab,0xc0,0x7f,0x4b,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x7e,0x0a},
    {0x65,0xcb,0x0a,0xa0,0x20,0xf5,0xda,0x79,0xa9,0xd7,0xd1,0x38,0xbe,0xab,0x4b,0xe2,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0xd9,0x0e},
    {0x97,0x32,0x36,0xfb,0x37,0x61,0xef,0x51,0x0a,0x77,0x9b,0xf2,0x1b,0x6b,0x3e,0xf9,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0xce,0x09},
    {0x94,0x72,0x65,0x90,0xea,0xd3,0x2c,0x44,0xb4,0x77,0x93,0x4c,0x47,0xd8,0x8a,0x86,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x5a,0x0e},
    {0xff,0x00,0x8c,0x3d,0xfb,0x43,0x61,0x64,0x87,0x68,0xf8,0xcb,0x24,0xc3,0x62,0xdf,0x73,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x30,0x0a},
    {0x19,0x0f,0x7b,0x5b,0x74,0xe1,0x8e,0x4d,0xea,0xaa,0xbf,0x34,0x0a,0x0c,0xca,0x18,0xd2,0x73,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0xa2,0x00},
    {0xbe,0xd1,0x74,0xd9,0x53,0x95,0x29,0x1e,0xee,0xc9,0xfe,0x61,0x82,0x47,0x56,0xf9,0x17,0xd2,0x73,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0xc1,0x02},
    {0x44,0x51,0x91,0x7a,0x51,0x4b,0x6c,0x06,0x47,0xf9,0x3a,0xfc,0x1d,0x90,0xf4,0xbf,0xf5,0x17,0xd2,0x73,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x31,0x01},
    {0x69,0x89,0x12,0xab,0x85,0xf6,0xed,0xe2,0x1d,0xa3,0x98,0x22,0x76,0x92,0x03,0x68,0xbe,0xf5,0x17,0xd2,0x73,0xec,0xce,0x3d,0x9a,0x30,0x7c,0x1b,0x41,0x99,0xb3,0x01}
    };
    typedef unsigned long long u64_;
    u64_ product[65];
    int i,j;
    for(i=0;i<65;i++) product[i]=0;
    for(i=0;i<32;i++){ u64_ ai=a[i]; for(j=0;j<32;j++) product[i+j]+=ai*(u64_)b[j]; }
    for(i=0;i<32;i++) product[i]+=(u64_)c[i];
    for(i=0;i<64;i++){ product[i+1]+=product[i]>>8; product[i]&=0xff; }

    /* Fold bytes 32..63 into bytes 0..31 using precomputed table */
    for(int iter=0;iter<10;iter++){
        int changed=0;
        for(int k=63;k>=32;k--){
            if(!product[k]) continue;
            changed=1;
            u64_ val=product[k]; product[k]=0;
            for(j=0;j<32;j++) product[j]+=val*(u64_)pow2mod[k-32][j];
            for(j=0;j<64;j++){ product[j+1]+=product[j]>>8; product[j]&=0xff; }
        }
        if(!changed) break;
    }

    /* Final reduction: subtract L if product[0..31] >= L */
    static const u8 L_bytes[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
        0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    /* Attempt subtraction: diff = product[0..31] - L */
    u8 diff[32]; int borrow=0;
    for(j=0;j<32;j++){
        int d=(int)product[j]-(int)L_bytes[j]-borrow;
        if(d<0){ borrow=1; d+=256; } else borrow=0;
        diff[j]=(u8)d;
    }
    /* If borrow==0, product>=L, use diff; else use product */
    for(j=0;j<32;j++) out[j]=(u8)(borrow? product[j] : diff[j]);
}

/* =========================================================================
 * sc_reduce64 -- reduce a 64-byte little-endian integer to a scalar mod L
 * ========================================================================= */
static void sc_reduce64(u8 *out, const u8 *s64)
{
    /* Reduce 64-byte little-endian integer mod L.
     * = s64[32..63] * 2^256 + s64[0..31]  (mod L)
     * = sc_muladd(s64[32..63], 2^256_mod_L, s64[0..31])  */
    static const u8 pow256[32] = {0x1d,0x95,0x98,0x8d,0x74,0x31,0xec,0xd6,0x70,0xcf,0x7d,0x73,0xf4,0x5b,0xef,0xc6,0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f};
    sc_muladd(out, s64+32, pow256, s64);
}


/* sc_muladd: out = (a*b+c) mod L, a,b,c all 32 bytes.
 * Schoolbook multiplication into 64-byte buffer, then sc_reduce64 (now fixed). */






/* ================================================================
 *  Public API
 * ================================================================ */

/* =========================================================================
 * ed25519_generate_keypair -- generate a random private seed and derive its
 *                             corresponding Ed25519 public key
 * ========================================================================= */
void ed25519_generate_keypair(uint8_t pub[32], uint8_t priv_seed[32])
{
    /* Fill priv_seed with hardware random bytes */
    extern void esp_fill_random(void*, size_t);
    esp_fill_random(priv_seed, 32);
    /* Derive public key */
    u8 az[64]; sha512(az, priv_seed, 32);
    az[0]&=248; az[31]&=63; az[31]|=64;
    ge A; ge_scalarmult(&A, az);
    ge_to_bytes(pub, &A);
}

/* =========================================================================
 * ed25519_sign -- produce a 64-byte Ed25519 signature (R || S) over msg
 * ========================================================================= */
void ed25519_sign(uint8_t sig[64],
                  const uint8_t *msg, size_t msglen,
                  const uint8_t pub[32], const uint8_t priv_seed[32])
{
    u8 az[64]; sha512(az, priv_seed, 32);
    az[0]&=248; az[31]&=63; az[31]|=64;

    /* nonce r = SHA512(az[32..63] || msg) mod L */
    u8 nonce_hash[64];
    {
        u8 *buf = (u8*)malloc(32+msglen);
        if(!buf) return;
        memcpy(buf, az+32, 32); memcpy(buf+32, msg, msglen);
        sha512(nonce_hash, buf, 32+msglen); free(buf);
    }
    u8 r[32]; sc_reduce64(r, nonce_hash);
    /* R = r*G */
    ge R; ge_scalarmult(&R, r); ge_to_bytes(sig, &R);
    /* k = SHA512(R || pub || msg) mod L */
    u8 k_hash[64];
    {
        u8 *buf = (u8*)malloc(64+msglen);
        if(!buf) return;
        memcpy(buf, sig, 32); memcpy(buf+32, pub, 32); memcpy(buf+64, msg, msglen);
        sha512(k_hash, buf, 64+msglen); free(buf);
    }
    u8 k[32]; sc_reduce64(k, k_hash);
    /* Log full pub for external verification */
    /* S = (r + k*az) mod L */
    sc_muladd(sig+32, k, az, r);
}

/* =========================================================================
 * ed25519_verify -- verify a 64-byte Ed25519 signature; returns 0 if valid,
 *                   -1 otherwise
 * ========================================================================= */
int ed25519_verify(const uint8_t sig[64],
                   const uint8_t *msg, size_t mlen,
                   const uint8_t pub[32])
{
    /* Copy inputs to DRAM-resident locals */
    u8 lpub[32]; memcpy(lpub, pub, 32);
    u8 lsig[64]; memcpy(lsig, sig, 64);


    /* 1. Decode A from pub */
    ge A;
    if(ge_from_bytes(&A, lpub) != 0) return -1;

    /* 2. Compute kA = k * A IMMEDIATELY (minimal stack at this point) */
    u8 k_hash[64];
    {
        u8 *buf = (u8*)malloc(64 + mlen);
        if(!buf) return -1;
        memcpy(buf, lsig, 32);
        memcpy(buf+32, lpub, 32);
        memcpy(buf+64, msg, mlen);
        sha512(k_hash, buf, 64 + mlen);
        free(buf);
    }
    u8 k[32]; sc_reduce64(k, k_hash);

    /* Log full k scalar bytes */
    /* Log A's Y limbs (Y encodes the pub key, easiest to verify) */
    ge kA;
    ge_scalarmult_base(&kA, k, A.X, A.Y, A.T);
    /* Log all kA limbs */
    u8 kA_b[32]; ge_to_bytes(kA_b, &kA);

    /* 3. Decode R from sig[0..31] */
    ge R_pt;
    if(ge_from_bytes(&R_pt, lsig) != 0) return -1;

    /* 4. Compute Rc = kA + R */
    ge Rc; ge_add(&Rc, &kA, &R_pt);
    u8 Rc_b[32]; ge_to_bytes(Rc_b, &Rc);

    /* 5. Compute sB = S * G */
    ge sB; ge_scalarmult(&sB, lsig+32);
    u8 sB_b[32]; ge_to_bytes(sB_b, &sB);

    if(memcmp(Rc_b, sB_b, 32) != 0) {
            return -1;
    }
    return 0;
}
