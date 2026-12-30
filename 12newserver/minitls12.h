/* minitls12.h - TLS 1.2 HTTPS client as a single-header library (from minitls 12/main.c).
 *
 *   In ONE .c file:   #define MINITLS12_IMPLEMENTATION
 *                     #include "minitls12.h"
 *   Elsewhere:        #include "minitls12.h"
 *   Build:            cc -O2 yourapp.c -o yourapp        (POSIX sockets; libc only)
 *
 * Usage:
 *   char err[256];
 *   if (mtls_init(NULL, err, sizeof err) < 0) { ...err... }          // once: loads the system CA bundle
 *   mtls_conn *c = mtls_connect("example.com", 443, NULL, err, sizeof err);
 *   if (!c) { ...err... }
 *   mtls_write(c, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", n);
 *   while ((n = mtls_read(c, buf, sizeof buf)) > 0) ...;               // 0 = closed, -1 = error
 *   mtls_close(c);
 * or simply:  int status = mtls_https_get("https://example.com/", stdout, NULL, err, sizeof err);
 *
 * Errors never exit the program: every call returns an error and the message (err / mtls_error).
 * Thread use: call mtls_init() once before starting threads; then each connection can live in its own thread.
 * Same limits as the original (see its notes): educational, not constant-time, no revocation checks.
 */
#if defined(MINITLS12_IMPLEMENTATION) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#  define _POSIX_C_SOURCE 200809L   /* getaddrinfo etc.; include minitls12.h FIRST in the implementation file */
#endif
#ifndef MINITLS12_H
#define MINITLS12_H
#include <stdio.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct mtls_conn mtls_conn;
typedef struct {
  int insecure;      /* 1 = do NOT check the certificate (testing only) */
  int timeout_s;     /* socket timeout in seconds (0 = 20) */
} mtls_opts;
/* load trusted roots; ca_bundle NULL = the system bundle. Returns the number of roots, -1 on error. */
int  mtls_init(const char *ca_bundle, char *err, size_t errlen);
void mtls_set_log(FILE *f);                 /* handshake log (NULL = quiet, the default) */
mtls_conn *mtls_connect(const char *host, int port, const mtls_opts *opts, char *err, size_t errlen);
long mtls_write(mtls_conn *c, const void *data, size_t len);   /* bytes written, or -1 */
long mtls_read(mtls_conn *c, void *buf, size_t cap);           /* >0 bytes, 0 = peer closed, -1 error */
const char *mtls_error(const mtls_conn *c);                    /* last error of this connection ("" if none) */
const char *mtls_cipher(const mtls_conn *c);                   /* e.g. TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
void mtls_close(mtls_conn *c);                                 /* close_notify + free (NULL is fine) */
/* GET a URL, follow up to 6 redirects, write the body to out. Returns the HTTP status, or -1. */
int  mtls_https_get(const char *url, FILE *out, const mtls_opts *opts, char *err, size_t errlen);

/* ---------------- server side (ECDSA P-256 or P-384 certificate + key, PEM files) ----------------
 *   mtls_server *srv = mtls_server_new("cert.pem", "key.pem", err, sizeof err);   // chain: leaf first
 *   int lfd = mtls_listen(8443, err, sizeof err);
 *   for (;;) { mtls_conn *c = mtls_accept(srv, lfd, NULL, err, sizeof err);      // one client, handshake done
 *              if (c) { mtls_read(c, ...); mtls_write(c, ...); mtls_close(c); } } // (or hand c to a thread)
 * Keys: "EC PRIVATE KEY" (SEC1) or "PRIVATE KEY" (PKCS#8), unencrypted. Suites: ECDHE-ECDSA AES-128/256-GCM,
 * groups X25519 / P-256 / P-384. Signatures use deterministic nonces (RFC 6979).                          */
typedef struct mtls_server mtls_server;
mtls_server *mtls_server_new(const char *cert_pem_file, const char *key_pem_file, char *err, size_t errlen);
void mtls_server_free(mtls_server *s);
int  mtls_listen(int port, char *err, size_t errlen);           /* listening socket (IPv6 + IPv4), or -1 */
mtls_conn *mtls_accept(mtls_server *s, int listen_fd, const mtls_opts *opts, char *err, size_t errlen);
/* the handshake on a socket you accepted yourself (the connection takes over fd, also on failure) */
mtls_conn *mtls_server_handshake(mtls_server *s, int fd, const mtls_opts *opts, char *err, size_t errlen);
#ifdef __cplusplus
}
#endif
#endif /* MINITLS12_H */

#ifdef MINITLS12_IMPLEMENTATION
#ifndef MINITLS12_IMPLEMENTATION_DONE
#define MINITLS12_IMPLEMENTATION_DONE
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define MTLS_THREAD_LOCAL _Thread_local
#elif defined(__GNUC__)
#  define MTLS_THREAD_LOCAL __thread
#else
#  define MTLS_THREAD_LOCAL
#endif
/* ---- notes from the original tls12demo.c ----
 * tls12demo.c — a TLS 1.2 (RFC 5246) HTTPS client written from scratch.
 * Single file, no crypto libraries, libc + POSIX sockets only.
 *
 *   cc -O2 -o tls12demo tls12demo.c
 *   ./tls12demo https://example.com/ [-o out.bin] [-c cafile.pem] [-k] [-t secs]
 *
 * Features:
 *  - ECDHE key exchange: X25519, secp256r1, secp384r1
 *  - AES-128/256-GCM, PRF-SHA256 / PRF-SHA384
 *  - X. : DER parse, chain build+verify vs CA bundle, expiry, hostname/SAN
 *  - Cert signatures: RSA PKCS#1 v1.5, RSA-PSS, ECDSA (P-256/P-384), SHA-256/384/512
 *  - SNI, HTTP/1.1 GET, redirect following, chunked transfer decoding
 *
 * WARNING: educational code. Not constant-time, no revocation checks (OCSP/CRL),
 * no session resumption, no client certs, no DHE/static-RSA/SHA-1/CBC.
 * Do not ship this in a product.
 
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <ctype.h>
#include <setjmp.h>

#ifdef MSG_NOSIGNAL
#  define MTLS_SEND_FLAGS MSG_NOSIGNAL
#else
#  define MTLS_SEND_FLAGS 0
#endif
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;

#define MAX_REC   40960
#define MAX_CHAIN 8
#define MAX_TRUST 1024
#define MAXHASH   64
#define BN_LIMBS  132            /* 4224 bits: RSA-4096 headroom + P-384 */

/* errors: inside an API call, die() jumps back to that call, which returns the message as an error.
   (outside any API call it prints and exits, like the original command-line tool) */
typedef struct { jmp_buf jb; char msg[256]; } mtls_jmp_t;
static MTLS_THREAD_LOCAL mtls_jmp_t *mtls_cur = NULL;
static FILE *mtls_logfp = NULL;                         /* NULL = quiet (default) */
static void die(const char *fmt, ...){
  va_list ap; va_start(ap,fmt);
  if(mtls_cur){ vsnprintf(mtls_cur->msg,sizeof mtls_cur->msg,fmt,ap); va_end(ap); longjmp(mtls_cur->jb,1); }
  fprintf(stderr,"\n!! "); vfprintf(stderr,fmt,ap); fprintf(stderr,"\n");
  va_end(ap); exit(1);
}
static void mtls_log(const char *fmt, ...){
  if(!mtls_logfp) return;
  va_list ap; va_start(ap,fmt);
  fprintf(mtls_logfp,"* "); vfprintf(mtls_logfp,fmt,ap); fprintf(mtls_logfp,"\n");
  va_end(ap);
}
static void mtls_eprintf(const char *fmt, ...){           /* the debug prints: only when logging is on */
  if(!mtls_logfp) return;
  va_list ap; va_start(ap,fmt); vfprintf(mtls_logfp,fmt,ap); va_end(ap);
}
static void *xmalloc(size_t n){ void*p=malloc(n); if(!p) die("oom"); return p; }
static void *xrealloc(void*p,size_t n){ p=realloc(p,n); if(!p) die("oom"); return p; }
static void put_be16(u8*p,u16 v){ p[0]=v>>8; p[1]=v; }
static void put_be24(u8*p,u32 v){ p[0]=v>>16; p[1]=v>>8; p[2]=v; }
static void put_be32(u8*p,u32 v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static void put_be64(u8*p,u64 v){ put_be32(p,(u32)(v>>32)); put_be32(p+4,(u32)v); }

/* ------------------------------------------------------------- byte cursor */
typedef struct { const u8 *p; size_t n; int err; } cur_t;
static u8  c_u8(cur_t*c){ if(c->n<1){c->err=1;return 0;} c->n--; return *c->p++; }
static u16 c_u16(cur_t*c){ u16 v=c_u8(c); return (v<<8)|c_u8(c); }
static u32 c_u24(cur_t*c){ u32 v=c_u8(c); v=(v<<8)|c_u8(c); return (v<<8)|c_u8(c); }
static const u8 *c_ptr(cur_t*c,size_t l){
  if(c->n<l){ c->err=1; return NULL; } c->n-=l; const u8*r=c->p; c->p+=l; return r;
}

/* ------------------------------------------------------------- grow buffer */
typedef struct { u8 *p; size_t len, cap; } buf_t;
static void buf_init(buf_t*b,size_t cap){ b->p=(u8*)xmalloc(cap); b->len=0; b->cap=cap; }
static void buf_put(buf_t*b,const void*d,size_t n){
  if(b->len+n>b->cap){ while(b->cap<b->len+n) b->cap*=2; b->p=(u8*)xrealloc(b->p,b->cap); }
  memcpy(b->p+b->len,d,n); b->len+=n;
}
static void buf_consume(buf_t*b,size_t n){ memmove(b->p,b->p+n,b->len-n); b->len-=n; }

/* ------------------------------------------------------------- randomness */
static void rnd_bytes(u8 *b, size_t n){
  int fd=open("/dev/urandom",O_RDONLY);
  if(fd<0) die("open /dev/urandom: %s",strerror(errno));
  size_t got=0;
  while(got<n){ ssize_t r=read(fd,b+got,n-got); if(r<=0) die("urandom read"); got+=r; }
  close(fd);
}

/* ------------------------------------------------------------- SHA-256 */
typedef struct { u32 h[8]; u64 len; u8 buf[64]; size_t blen; } sha256_ctx;
static const u32 K256[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void s256_blk(sha256_ctx*c,const u8*p){
  u32 w[64],a,b,d,e,f,g,h,t1,t2,cc;
  for(int i=0;i<16;i++) w[i]=((u32)p[4*i]<<24)|((u32)p[4*i+1]<<16)|((u32)p[4*i+2]<<8)|(u32)p[4*i+3];
  for(int i=16;i<64;i++){
    u32 s0=ROR32(w[i-15],7)^ROR32(w[i-15],18)^(w[i-15]>>3);
    u32 s1=ROR32(w[i-2],17)^ROR32(w[i-2],19)^(w[i-2]>>10);
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
  for(int i=0;i<64;i++){
    u32 S1=ROR32(e,6)^ROR32(e,11)^ROR32(e,25);
    u32 ch=(e&f)^((~e)&g);
    t1=h+S1+ch+K256[i]+w[i];
    u32 S0=ROR32(a,2)^ROR32(a,13)^ROR32(a,22);
    u32 mj=(a&b)^(a&cc)^(b&cc);
    t2=S0+mj;
    h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
  }
  c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void s256_init(sha256_ctx*c){
  static const u32 iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                          0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  memcpy(c->h,iv,32); c->len=0; c->blen=0;
}
static void s256_update(sha256_ctx*c,const void*d,size_t n){
  const u8*p=(const u8*)d; c->len+=n;
  while(n){ size_t k=64-c->blen; if(k>n)k=n; memcpy(c->buf+c->blen,p,k);
    c->blen+=k;p+=k;n-=k; if(c->blen==64){s256_blk(c,c->buf);c->blen=0;} }
}
static void s256_final(sha256_ctx*c,u8*out){
  u64 bits=c->len*8; u8 z=0x80;
  s256_update(c,&z,1); z=0;
  while(c->blen!=56) s256_update(c,&z,1);
  u8 lb[8]; put_be64(lb,bits); s256_update(c,lb,8);
  for(int i=0;i<8;i++) put_be32(out+4*i,c->h[i]);
}

/* ------------------------------------------------------------- SHA-512/384 */
typedef struct { u64 h[8]; u64 len; u8 buf[128]; size_t blen; } sha512_ctx;
#define ROR64(x,n) (((x)>>(n))|((x)<<(64-(n))))
static const u64 K512[80]={
 0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
 0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
 0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
 0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
 0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
 0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
 0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
 0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
 0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
 0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
 0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
 0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
 0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
 0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
 0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
 0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
 0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
 0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
 0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
 0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};
static void s512_blk(sha512_ctx*c,const u8*p){
  u64 w[80],a,b,d,e,f,g,h,t1,t2,cc;
  for(int i=0;i<16;i++){
    w[i]=0; for(int j=0;j<8;j++) w[i]=(w[i]<<8)|p[8*i+j];
  }
  for(int i=16;i<80;i++){
    u64 s0=ROR64(w[i-15],1)^ROR64(w[i-15],8)^(w[i-15]>>7);   /* sigma0 uses w[i-15] (FIPS 180-4) */
    u64 s1=ROR64(w[i-2],19)^ROR64(w[i-2],61)^(w[i-2]>>6);
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
  for(int i=0;i<80;i++){
    u64 S1=ROR64(e,14)^ROR64(e,18)^ROR64(e,41);
    u64 ch=(e&f)^((~e)&g);
    t1=h+S1+ch+K512[i]+w[i];
    u64 S0=ROR64(a,28)^ROR64(a,34)^ROR64(a,39);
    u64 mj=(a&b)^(a&cc)^(b&cc);
    t2=S0+mj;
    h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
  }
  c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void s512_init_core(sha512_ctx*c,const u64 iv[8]){
  memcpy(c->h,iv,64); c->len=0; c->blen=0;
}
static void s512_init(sha512_ctx*c){
  static const u64 iv[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
  s512_init_core(c,iv);
}
static void s384_init(sha512_ctx*c){
  static const u64 iv[8]={0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,
    0x152fecd8f70e5939ULL,0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,
    0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL};
  s512_init_core(c,iv);
}
static void s512_update(sha512_ctx*c,const void*d,size_t n){
  const u8*p=(const u8*)d; c->len+=n;
  while(n){ size_t k=128-c->blen; if(k>n)k=n; memcpy(c->buf+c->blen,p,k);
    c->blen+=k;p+=k;n-=k; if(c->blen==128){s512_blk(c,c->buf);c->blen=0;} }
}
static void s512_final_core(sha512_ctx*c,u8*out,int words){
  u64 hi=c->len>>61, lo=c->len<<3; u8 z=0x80;
  s512_update(c,&z,1); z=0;
  while(c->blen!=112) s512_update(c,&z,1);
  u8 lb[16]; put_be64(lb,hi); put_be64(lb+8,lo); s512_update(c,lb,16);
  for(int i=0;i<words;i++) for(int j=0;j<8;j++) out[8*i+j]=(u8)(c->h[i]>>(56-8*j));
}
static void s512_final(sha512_ctx*c,u8*out){ s512_final_core(c,out,8); }
static void s384_final(sha512_ctx*c,u8*out){ s512_final_core(c,out,6); }

/* ------------------------------------------------------------- hash abstraction */
typedef struct {
  size_t hlen, block, csz;
  void (*init)(void*); void (*update)(void*,const void*,size_t); void (*final)(void*,u8*);
} hash_t;
static void i256(void*c){ s256_init((sha256_ctx*)c); }
static void u256(void*c,const void*d,size_t n){ s256_update((sha256_ctx*)c,d,n); }
static void f256(void*c,u8*o){ s256_final((sha256_ctx*)c,o); }
static void i384(void*c){ s384_init((sha512_ctx*)c); }
static void i512(void*c){ s512_init((sha512_ctx*)c); }
static void u512(void*c,const void*d,size_t n){ s512_update((sha512_ctx*)c,d,n); }
static void f384(void*c,u8*o){ s384_final((sha512_ctx*)c,o); }
static void f512(void*c,u8*o){ s512_final((sha512_ctx*)c,o); }
static const hash_t H256={32,64,sizeof(sha256_ctx),i256,u256,f256};
static const hash_t H384={48,128,sizeof(sha512_ctx),i384,u512,f384};
static const hash_t H512={64,128,sizeof(sha512_ctx),i512,u512,f512};

static void hash_once(const hash_t*h,const void*m,size_t n,u8*out){
  u8 ctx[256]; h->init(ctx); h->update(ctx,m,n); h->final(ctx,out);
}
static void hash_two(const hash_t*h,const void*a,size_t an,const void*b,size_t bn,u8*out){
  u8 ctx[256]; h->init(ctx); h->update(ctx,a,an); h->update(ctx,b,bn); h->final(ctx,out);
}
static void hmac_calc(const hash_t*h,const u8*key,size_t klen,
                      const u8*a,size_t an,const u8*b,size_t bn,u8*out){
  u8 k0[128], ih[64], oh[64];
  memset(k0,0,h->block);
  if(klen>h->block) hash_once(h,key,klen,k0); else memcpy(k0,key,klen);
  u8 ipad[128],opad[128];
  for(size_t i=0;i<h->block;i++){ ipad[i]=k0[i]^0x36; opad[i]=k0[i]^0x5c; }
  u8 ctx[256];
  h->init(ctx); h->update(ctx,ipad,h->block); h->update(ctx,a,an); h->update(ctx,b,bn);
  h->final(ctx,ih);
  h->init(ctx); h->update(ctx,opad,h->block); h->update(ctx,ih,h->hlen);
  h->final(ctx,oh);
  memcpy(out,oh,h->hlen);
}
/* TLS 1.2 PRF */
static void prf(const hash_t*h,const u8*sec,size_t slen,const char*label,
                const u8*seed,size_t seedlen,u8*out,size_t outlen){
  size_t ll=strlen(label);
  u8 A[MAXHASH];
  u8 cat[1024];
  if(ll+seedlen>sizeof cat) die("prf seed too big");
  memcpy(cat,label,ll); memcpy(cat+ll,seed,seedlen);
  hmac_calc(h,sec,slen,cat,ll+seedlen,NULL,0,A);
  while(outlen){
    u8 P[MAXHASH];
    hmac_calc(h,sec,slen,A,h->hlen,cat,ll+seedlen,P);
    size_t n = outlen<h->hlen ? outlen : h->hlen;
    memcpy(out,P,n); out+=n; outlen-=n;
    hmac_calc(h,sec,slen,A,h->hlen,NULL,0,A);
  }
}

/* ------------------------------------------------------------- AES (encrypt only) */
typedef struct { u8 rk[240]; int nr; } aes_ctx;
static u8 AES_S[256];
static u8 gf_mul(u8 a,u8 b){ u8 r=0; while(b){ if(b&1) r^=a; u8 hi=a&0x80; a<<=1; if(hi) a^=0x1b; b>>=1; } return r; }
static u8 rol8(u8 x,int n){ return (x<<n)|(x>>(8-n)); }
static void aes_init_sbox(void){
  for(int i=0;i<256;i++){
    u8 inv=0;
    if(i){ u8 base=(u8)i,e=254,p=1;
      while(e){ if(e&1) p=gf_mul(p,base); base=gf_mul(base,base); e>>=1; }
      inv=p;
    }
    AES_S[i]=inv^rol8(inv,1)^rol8(inv,2)^rol8(inv,3)^rol8(inv,4)^0x63;
  }
}
static u8 xt(u8 x){ return (x<<1)^((x>>7)*0x1b); }
static void aes_setkey(aes_ctx*c,const u8*key,int bits){
  int nk=bits/32; c->nr=nk+6;
  memcpy(c->rk,key,4*nk);
  static const u8 rcon[10]={1,2,4,8,0x10,0x20,0x40,0x80,0x1b,0x36};
  for(int i=nk;i<4*(c->nr+1);i++){
    u8 t[4]; memcpy(t,c->rk+4*(i-1),4);
    if(i%nk==0){
      u8 tmp=t[0]; t[0]=AES_S[t[1]]^rcon[i/nk-1]; t[1]=AES_S[t[2]]; t[2]=AES_S[t[3]]; t[3]=AES_S[tmp];
    } else if(nk>6 && i%nk==4){
      for(int j=0;j<4;j++) t[j]=AES_S[t[j]];
    }
    for(int j=0;j<4;j++) c->rk[4*i+j]=c->rk[4*(i-nk)+j]^t[j];
  }
}
static void aes_enc(const aes_ctx*c,const u8 in[16],u8 out[16]){
  u8 s[16],t[16];
  memcpy(s,in,16);
  for(int j=0;j<16;j++) s[j]^=c->rk[j];
  for(int r=1;r<=c->nr;r++){
    for(int j=0;j<16;j++) s[j]=AES_S[s[j]];
    for(int cc=0;cc<4;cc++) for(int rr=0;rr<4;rr++) t[4*cc+rr]=s[4*((cc+rr)&3)+rr];
    if(r<c->nr) for(int cc=0;cc<4;cc++){
      u8 a0=t[4*cc],a1=t[4*cc+1],a2=t[4*cc+2],a3=t[4*cc+3];
      s[4*cc]  =xt(a0)^xt(a1)^a1^a2^a3;
      s[4*cc+1]=a0^xt(a1)^xt(a2)^a2^a3;
      s[4*cc+2]=a0^a1^xt(a2)^xt(a3)^a3;
      s[4*cc+3]=xt(a0)^a0^a1^a2^xt(a3);
    } else memcpy(s,t,16);
    for(int j=0;j<16;j++) s[j]^=c->rk[16*r+j];
  }
  memcpy(out,s,16);
}

/* ------------------------------------------------------------- AES-GCM (RFC 5288) */
static void gcm_mul(u8 Z[16],const u8 H[16]){
  u8 V[16],R[16]; memcpy(V,H,16); memset(R,0,16);
  for(int i=0;i<128;i++){
    if(Z[i>>3]&(0x80>>(i&7))) for(int j=0;j<16;j++) R[j]^=V[j];
    int lsb=V[15]&1;
    for(int j=15;j>0;j--) V[j]=(V[j]>>1)|(V[j-1]<<7);
    V[0]>>=1;
    if(lsb) V[0]^=0xe1;
  }
  memcpy(Z,R,16);
}
static void gcm_block(u8 Z[16],const u8 X[16],const u8 H[16]){
  for(int i=0;i<16;i++) Z[i]^=X[i];
  gcm_mul(Z,H);
}
/* in==out allowed; len arbitrary; writes len+16 bytes (ct||tag) */
static void gcm_crypt(const aes_ctx*k,const u8 H[16],const u8 iv[12],
                      const u8*aad,size_t aadlen,const u8*in,size_t len,u8*out,u8 tag[16]){
  u8 J0[16],ctr[16],ks[16],Z[16];
  memcpy(J0,iv,12); put_be32(J0+12,1);
  memset(Z,0,16);
  for(size_t i=0;i<aadlen;i+=16){ u8 b[16]; memset(b,0,16);
    memcpy(b,aad+i,(aadlen-i<16)?aadlen-i:16); gcm_block(Z,b,H); }
  memcpy(ctr,J0,16);
  const u8 *src=in; u8 one[16];
  for(size_t i=0;i<len;i+=16){
    for(int j=15;j>=12;j--) if(++ctr[j]) break;
    aes_enc(k,ctr,ks);
    size_t n=(len-i<16)?len-i:16;
    if(out==in){ memcpy(one,src+i,n); for(size_t j=0;j<n;j++) out[i+j]=one[j]^ks[j];
      u8 b[16]; memset(b,0,16); memcpy(b,out+i,n); gcm_block(Z,b,H); }
    else { for(size_t j=0;j<n;j++) out[i+j]=src[i+j]^ks[j];
      u8 b[16]; memset(b,0,16); memcpy(b,out+i,n); gcm_block(Z,b,H); }
  }
  u8 lb[16]; put_be64(lb,(u64)aadlen*8); put_be64(lb+8,(u64)len*8);
  gcm_block(Z,lb,H);
  aes_enc(k,J0,ks);
  for(int i=0;i<16;i++) tag[i]=ks[i]^Z[i];
}
/* returns 0 on tag ok */
static int gcm_decrypt(const aes_ctx*k,const u8 H[16],const u8 iv[12],
                       const u8*aad,size_t aadlen,const u8*in,size_t len,u8*out,const u8 tag[16]){
  u8 J0[16],ctr[16],ks[16],Z[16];
  memcpy(J0,iv,12); put_be32(J0+12,1);
  memset(Z,0,16);
  
  // Hash AAD
  for(size_t i=0;i<aadlen;i+=16){ u8 b[16]; memset(b,0,16);
    memcpy(b,aad+i,(aadlen-i<16)?aadlen-i:16); gcm_block(Z,b,H); }
    
  memcpy(ctr,J0,16);
  
  // Decrypt and Hash Ciphertext (in)
  for(size_t i=0;i<len;i+=16){
    for(int j=15;j>=12;j--) if(++ctr[j]) break;
    aes_enc(k,ctr,ks);
    size_t n=(len-i<16)?len-i:16;
    // copy the CIPHERTEXT block first: out and in may overlap (the record is decrypted in place, out = in-8),
    // so writing the plaintext would overwrite ciphertext bytes that GHASH still needs
    u8 b[16]; memset(b,0,16); memcpy(b,in+i,n);
    gcm_block(Z,b,H);
    for(size_t j=0;j<n;j++) out[i+j]=b[j]^ks[j]; // Decrypt
  }
  
  // Finalize GHASH
  u8 lb[16]; put_be64(lb,(u64)aadlen*8); put_be64(lb+8,(u64)len*8);
  gcm_block(Z,lb,H);
  
  // Generate Tag
  aes_enc(k,J0,ks);
  u8 mytag[16];
  for(int i=0;i<16;i++) mytag[i]=ks[i]^Z[i];
  
  // Constant-time compare
  int diff=0; for(int i=0;i<16;i++) diff|=mytag[i]^tag[i];
  return diff? -1 : 0;
}

/* ------------------------------------------------------------- base64 */
static int b64_val(int ch){
  if(ch>='A'&&ch<='Z')return ch-'A'; if(ch>='a'&&ch<='z')return ch-'a'+26;
  if(ch>='0'&&ch<='9')return ch-'0'+52; if(ch=='+')return 62; if(ch=='/')return 63;
  return -1;
}
static size_t b64_decode(const char*in,size_t inlen,u8*out){
  size_t o=0; int buf=0,nb=0;
  for(size_t i=0;i<inlen;i++){
    if(in[i]=='=') break;
    int v=b64_val((unsigned char)in[i]);
    if(v<0) continue;
    buf=(buf<<6)|v; nb++;
    if(nb==4){ out[o++]=buf>>16; out[o++]=buf>>8; out[o++]=buf; nb=0; buf=0; }
  }
  if(nb==3){ out[o++]=buf>>10; out[o++]=buf>>2; }
  else if(nb==2){ out[o++]=buf>>4; }
  return o;
}

/* ------------------------------------------------------------- generic big nums */
typedef struct { u32 l[BN_LIMBS]; int n; } bn_t;
static void bn_zero(bn_t*a){ memset(a,0,sizeof*a); a->n=1; }
static void bn_norm(bn_t*a){ while(a->n>1 && !a->l[a->n-1]) a->n--; }
static int bn_cmp(const bn_t*a,const bn_t*b){       /* compares values: leading zero limbs do not count */
  int an=a->n, bn=b->n; while(an>1&&!a->l[an-1]) an--; while(bn>1&&!b->l[bn-1]) bn--;
  if(an!=bn) return an<bn?-1:1;
  for(int i=an-1;i>=0;i--) if(a->l[i]!=b->l[i]) return a->l[i]<b->l[i]?-1:1;
  return 0;
}
static u32 bn_sub(bn_t*a,const bn_t*b){       /* a -= b, returns borrow */
  u64 borrow=0;
  for(int i=0;i<a->n;i++){
    u64 sub=(i<b->n?b->l[i]:0)+borrow;
    u64 v=(u64)a->l[i]-sub;
    a->l[i]=(u32)v; borrow=(v>>63)&1;
  }
  return (u32)borrow;
}
static int bn_is_zero(const bn_t*a){ for(int i=0;i<a->n;i++) if(a->l[i]) return 0; return 1; }
static int bn_bits(const bn_t*a){
  for(int i=a->n-1;i>=0;i--) if(a->l[i]){
    int b=32; while(b>0 && !(a->l[i]>>(b-1))) b--;
    return 32*i+b;
  }
  return 0;
}
static int bn_bit(const bn_t*a,int i){
  int w=i>>5; if(w>=a->n) return 0; return (a->l[w]>>(i&31))&1;
}
static void bn_from_be(bn_t*a,const u8*p,size_t n){
  bn_zero(a);
  while(n>0 && p[0]==0){ p++; n--; }
  if(n==0) return;
  int limbs=(int)((n+3)/4); if(limbs>BN_LIMBS) die("bignum too big (%zu bytes)",n);
  a->n=limbs;
  for(size_t i=0;i<n;i++){
    size_t pos=n-1-i;
    a->l[pos>>2]|=(u32)p[i]<<((pos&3)*8);
  }
}
static void bn_to_be(const bn_t*a,u8*out,size_t outlen){
  memset(out,0,outlen);
  int bytes=bn_bits(a); bytes=(bytes+7)/8;
  if((size_t)bytes>outlen) bytes=outlen;
  for(int i=0;i<bytes;i++){
    int bitpos=8*i;
    out[outlen-1-i]=(u8)(a->l[bitpos>>5]>>(bitpos&31));
  }
}
/* Montgomery context */
typedef struct { bn_t m; int s; u32 np; bn_t r2; } mont_ctx;
static void mont_init(mont_ctx*c,const bn_t*m){
  memset(c,0,sizeof*c);
  c->m=*m; bn_norm(&c->m); c->s=c->m.n;
  u32 x=c->m.l[0];
  for(int i=0;i<5;i++) x*=2-c->m.l[0]*x;      /* x = m0^-1 mod 2^32 */
  c->np=(u32)0-x;                              /* np: m0*np = -1 */
bn_t v;
bn_zero(&v);
v.n = c->s;       /* Important: operate on all modulus limbs */
v.l[0] = 1;

  for(int i=0;i<64*c->s;i++){                  /* v = 2^(64s) mod m */
    u32 carry=v.l[c->s-1]>>31;
    for(int j=c->s-1;j>0;j--) v.l[j]=(v.l[j]<<1)|(v.l[j-1]>>31);
    v.l[0]<<=1;
    if(carry || bn_cmp(&v,&c->m)>=0) bn_sub(&v,&c->m);
  }
  c->r2=v;
}
static void mont_mul(const mont_ctx*c,const bn_t*a,const bn_t*b,bn_t*out){
  int s=c->s; u32 t[BN_LIMBS+2]; memset(t,0,sizeof t);
  for(int i=0;i<s;i++){
    u64 cc=0,x;
    for(int j=0;j<s;j++){ x=(u64)a->l[j]*b->l[i]+t[j]+cc; t[j]=(u32)x; cc=x>>32; }
    x=(u64)t[s]+cc; t[s]=(u32)x; t[s+1]=(u32)(x>>32);
    u32 q=t[0]*c->np;
    x=(u64)q*c->m.l[0]+t[0]; cc=x>>32;
    for(int j=1;j<s;j++){ x=(u64)q*c->m.l[j]+t[j]+cc; t[j-1]=(u32)x; cc=x>>32; }
    x=(u64)t[s]+cc; t[s-1]=(u32)x; t[s]=t[s+1]+(u32)(x>>32); t[s+1]=0;
  }
u32 high = t[s];

  memcpy(out->l, t, 4*s);
  memset(out->l+s, 0, 4*(BN_LIMBS-s));
  out->n = s;

  if (high || bn_cmp(out, &c->m) >= 0) {
    u32 borrow = bn_sub(out, &c->m);
    if (high < borrow)
      die("Montgomery reduction underflow");
    high -= borrow;
  }

  if (high != 0)
    die("Montgomery reduction overflow");

  bn_norm(out);


/* The Montgomery result may have an extra high limb. */
if(high || bn_cmp(out, &c->m) >= 0) {
    u32 borrow = bn_sub(out, &c->m);
    high -= borrow;
    if(high != 0) {
        die("Montgomery reduction overflow");
    }
}

}
static void bn_modpow(bn_t*out,const bn_t*base,const bn_t*exp,const bn_t*mod){
  mont_ctx c; mont_init(&c,mod);
  bn_t bR,acc,tmp,one;
  bn_zero(&one); one.l[0]=1;
  if(bn_cmp(base,mod)>=0){ bn_t r=*base; bn_sub(&r,mod); mont_mul(&c,&r,&c.r2,&bR); }
  else mont_mul(&c,base,&c.r2,&bR);
  mont_mul(&c,&c.r2,&one,&acc);               /* acc = R mod m */
  for(int i=bn_bits(exp)-1;i>=0;i--){
    mont_mul(&c,&acc,&acc,&tmp); acc=tmp;
    if(bn_bit(exp,i)){ mont_mul(&c,&acc,&bR,&tmp); acc=tmp; }
  }
  mont_mul(&c,&acc,&one,out);
}
/* out = a*b mod m (normal form in/out), reuses ctx */
static void bn_modmul_c(const mont_ctx*c,const bn_t*a,const bn_t*b,bn_t*out){
  bn_t t; mont_mul(c,a,&c->r2,&t); mont_mul(c,&t,b,out);
}
static void bn_modmul(const bn_t*a,const bn_t*b,const bn_t*m,bn_t*out){
  mont_ctx c; mont_init(&c,m); bn_modmul_c(&c,a,b,out);
}
static void bn_modadd(bn_t*out,const bn_t*a,const bn_t*b,const bn_t*m){
  u64 carry=0;
  for(int i=0;i<m->n;i++){
    u64 v=(u64)a->l[i]+b->l[i]+carry;
    out->l[i]=(u32)v; carry=v>>32;
  }
  out->n=m->n; memset(out->l+m->n,0,4*(BN_LIMBS-m->n));
  if(carry || bn_cmp(out,m)>=0) bn_sub(out,m);
}
static void bn_modsub(bn_t*out,const bn_t*a,const bn_t*b_in,const bn_t*m){
  bn_t bcopy=*b_in; const bn_t*b=&bcopy;      /* out may be the same object as b: copy it before *out=*a */
  if(bn_cmp(a,b)>=0){ *out=*a; bn_sub(out,b); }
  else { *out=*a;
    u64 carry=0;
    for(int i=0;i<m->n;i++){ u64 v=(u64)a->l[i]+m->l[i]+carry; out->l[i]=(u32)v; carry=v>>32; }
    out->n=m->n; bn_sub(out,b);
  }
}
static void bn_modinv(bn_t*out,const bn_t*a,const bn_t*m){   /* m prime */
  bn_t e=*m;
  u64 borrow=0; u32 sub=2;
  for(int i=0;i<e.n;i++){ u64 v=(u64)e.l[i]-sub-borrow; e.l[i]=(u32)v; borrow=(v>>63)&1; sub=0; }
  bn_norm(&e);
  bn_modpow(out,a,&e,m);
}
static void bn_shr(bn_t*a,int k){
  if(k<=0) return;
  int w=k>>5, r=k&31;
  for(int i=0;i+w<a->n;i++) a->l[i]=(a->l[i+w]>>r)|((r&&i+w+1<a->n)?a->l[i+w+1]<<(32-r):0);
  for(int i=(a->n-w>a->n?0:a->n-w);i<a->n;i++) a->l[i]=0;
  a->n=a->n-w; if(a->n<1) a->n=1;
  bn_norm(a);
}

/* ------------------------------------------------------------- NIST curves */
#define CURVE_P256 1
#define CURVE_P384 2
typedef struct { int id; size_t flen; bn_t p,n,b,gx,gy; } curve_t;

static void curve_bn(bn_t*a,const char*hex){
  size_t n=strlen(hex)/2; u8 raw[64];
  for(size_t i=0;i<n;i++){
    unsigned v; sscanf(hex+2*i,"%2x",&v); raw[i]=v;
  }
  bn_from_be(a,raw,n);
}
static curve_t C256,C384;
static void curves_init(void){
  curve_bn(&C256.p,"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
  curve_bn(&C256.n,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
  curve_bn(&C256.gx,"6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");   /* official P-256 Gx (FIPS 186-4) */
  curve_bn(&C256.gy,"4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
  C256.id=CURVE_P256; C256.flen=32;
  curve_bn(&C384.p,"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF");
  curve_bn(&C384.n,"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973");
  curve_bn(&C384.gx,"AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7");
  curve_bn(&C384.gy,"3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F");
  C384.id=CURVE_P384; C384.flen=48;
  /* b = gy^2 - gx^3 - a*gx (mod p), with a = -3; avoids hardcoding b */
  curve_t *cs[2]={&C256,&C384};
  for(int k=0;k<2;k++){
    curve_t*c=cs[k];
    bn_t x2,x3,ax,t;
    bn_modmul(&c->gx,&c->gx,&c->p,&x2);
    bn_modmul(&x2,&c->gx,&c->p,&x3);
    bn_modadd(&t,&c->gx,&c->gx,&c->p);
    bn_modadd(&ax,&t,&c->gx,&c->p);                                /* 3x */
    bn_modmul(&c->gy,&c->gy,&c->p,&t);                             /* y^2 */
    bn_modsub(&t,&t,&x3,&c->p);                                    /* y^2 - x^3 */
    bn_modadd(&c->b,&t,&ax,&c->p);                                 /* b = y^2 - x^3 + 3x */
  }
}
static const curve_t *curve_by_id(int id){ return id==CURVE_P256?&C256:&C384; }

typedef struct { bn_t x,y; int inf; } ec_pt;
static void ec_dbl(const mont_ctx*cp,const bn_t*p,ec_pt*R,const ec_pt*P){
  if(P->inf || bn_is_zero(&P->y)){ R->inf=1; return; }
  bn_t x2,t3,three,num,den,inv,lam,x3,y3,dx;
  bn_zero(&three); three.l[0]=3;
  bn_modmul_c(cp,&P->x,&P->x,&x2);
  bn_modadd(&t3,&x2,&x2,p); bn_modadd(&t3,&t3,&x2,p);
  bn_modsub(&num,&t3,&three,p);                    /* 3x^2 - 3  (a = -3) */
  bn_modadd(&den,&P->y,&P->y,p);
  bn_modinv(&inv,&den,p);
  bn_modmul_c(cp,&num,&inv,&lam);
  bn_modmul_c(cp,&lam,&lam,&x3);
  bn_modsub(&x3,&x3,&P->x,p); bn_modsub(&x3,&x3,&P->x,p);
  bn_modsub(&dx,&P->x,&x3,p);
  bn_modmul_c(cp,&lam,&dx,&y3);
  bn_modsub(&y3,&y3,&P->y,p);
  R->x=x3; R->y=y3; R->inf=0;
}
static void ec_add(const mont_ctx*cp,const bn_t*p,ec_pt*R,const ec_pt*A,const ec_pt*B){
  if(A->inf){ *R=*B; return; }
  if(B->inf){ *R=*A; return; }
  if(bn_cmp(&A->x,&B->x)==0){
    if(bn_cmp(&A->y,&B->y)==0){ ec_dbl(cp,p,R,A); return; }
    R->inf=1; return;
  }
  bn_t dy,dx,inv,lam,x3,y3,t;
  bn_modsub(&dy,&B->y,&A->y,p);
  bn_modsub(&dx,&B->x,&A->x,p);
  bn_modinv(&inv,&dx,p);
  bn_modmul_c(cp,&dy,&inv,&lam);
  bn_modmul_c(cp,&lam,&lam,&x3);
  bn_modsub(&x3,&x3,&A->x,p); bn_modsub(&x3,&x3,&B->x,p);
  bn_modsub(&t,&A->x,&x3,p);
  bn_modmul_c(cp,&lam,&t,&y3);
  bn_modsub(&y3,&y3,&A->y,p);
  R->x=x3; R->y=y3; R->inf=0;
}
static void ec_mul(const mont_ctx*cp,const bn_t*p,ec_pt*R,const ec_pt*G,const bn_t*k){
  R->inf=1;
  for(int i=bn_bits(k)-1;i>=0;i--){
    ec_pt tmp;
    ec_dbl(cp,p,&tmp,R); *R=tmp;
    if(bn_bit(k,i)){ ec_add(cp,p,&tmp,R,G); *R=tmp; }
  }
}
static int ec_on_curve(const curve_t*c,const bn_t*x,const bn_t*y){
  mont_ctx cp; mont_init(&cp,&c->p);
  bn_t x2,x3,ax,rhs,y2,three;
  bn_zero(&three); three.l[0]=3;
  bn_modmul_c(&cp,x,x,&x2);
  bn_modmul_c(&cp,&x2,x,&x3);
  bn_modadd(&rhs,x,x,&c->p); bn_modadd(&rhs,&rhs,x,&c->p);
  bn_modsub(&rhs,&x3,&rhs,&c->p);
  bn_modadd(&rhs,&rhs,&c->b,&c->p);
  bn_modmul_c(&cp,y,y,&y2);
  return bn_cmp(&rhs,&y2)==0;
}

/* ------------------------------------------------------------- X25519 (RFC 7748) */
typedef struct { u64 v[5]; } fe255;
#define M51 0x7FFFFFFFFFFFFULL
static void fe255_add(fe255*r,const fe255*a,const fe255*b){ for(int i=0;i<5;i++) r->v[i]=a->v[i]+b->v[i]; }
static void fe255_sub(fe255*r,const fe255*a,const fe255*b){
  static const fe255 p2={{0xFFFFFFFFFFFDAULL,0xFFFFFFFFFFFFEULL,0xFFFFFFFFFFFFEULL,0xFFFFFFFFFFFFEULL,0xFFFFFFFFFFFFEULL}};
  for(int i=0;i<5;i++) r->v[i]=a->v[i]+p2.v[i]-b->v[i];
}
static void fe255_mul(fe255*r,const fe255*a,const fe255*b){
  unsigned __int128 t0,t1,t2,t3,t4;
  u64 a0=a->v[0],a1=a->v[1],a2=a->v[2],a3=a->v[3],a4=a->v[4];
  u64 b0=b->v[0],b1=b->v[1],b2=b->v[2],b3=b->v[3],b4=b->v[4];
  typedef unsigned __int128 u128;           /* every product must be 128-bit: limbs are ~2^51, a u64*u64 product overflows */
  t0=(u128)a0*b0+19*((u128)a1*b4+(u128)a2*b3+(u128)a3*b2+(u128)a4*b1);
  t1=(u128)a0*b1+(u128)a1*b0+19*((u128)a2*b4+(u128)a3*b3+(u128)a4*b2);
  t2=(u128)a0*b2+(u128)a1*b1+(u128)a2*b0+19*((u128)a3*b4+(u128)a4*b3);
  t3=(u128)a0*b3+(u128)a1*b2+(u128)a2*b1+(u128)a3*b0+19*((u128)a4*b4);
  t4=(u128)a0*b4+(u128)a1*b3+(u128)a2*b2+(u128)a3*b1+(u128)a4*b0;
  u64 c;
  c=(u64)(t0>>51); t0&=M51; t1+=c;
  c=(u64)(t1>>51); t1&=M51; t2+=c;
  c=(u64)(t2>>51); t2&=M51; t3+=c;
  c=(u64)(t3>>51); t3&=M51; t4+=c;
  c=(u64)(t4>>51); t4&=M51; t0+=19*c;
  c=(u64)(t0>>51); t0&=M51; t1+=c;
  r->v[0]=t0;r->v[1]=t1;r->v[2]=t2;r->v[3]=t3;r->v[4]=t4;
}
static void fe255_sq(fe255*r,const fe255*a){ fe255_mul(r,a,a); }
static void fe255_mul_small(fe255*r,const fe255*a,u64 k){
  u64 c=0;
  for(int i=0;i<5;i++){ __int128 x=(__int128)a->v[i]*k+c; r->v[i]=(u64)x&M51; c=(u64)(x>>51); }
  r->v[0]+=19*c;
}
static void fe255_frombytes(fe255*r,const u8 b[32]){
  u64 t[4];
  for(int i=0;i<4;i++){ t[i]=0; for(int j=7;j>=0;j--) t[i]=(t[i]<<8)|b[8*i+j]; }
  r->v[0]=t[0]&M51;
  r->v[1]=((t[0]>>51)|(t[1]<<13))&M51;
  r->v[2]=((t[1]>>38)|(t[2]<<26))&M51;
  r->v[3]=((t[2]>>25)|(t[3]<<39))&M51;
  r->v[4]=(t[3]>>12)&M51;
}
static void fe255_tobytes(u8 out[32],const fe255*a){
  fe255 t=*a; u64 c;
  c=t.v[0]>>51; t.v[0]&=M51; t.v[1]+=c;
  c=t.v[1]>>51; t.v[1]&=M51; t.v[2]+=c;
  c=t.v[2]>>51; t.v[2]&=M51; t.v[3]+=c;
  c=t.v[3]>>51; t.v[3]&=M51; t.v[4]+=c;
  c=t.v[4]>>51; t.v[4]&=M51; t.v[0]+=19*c;
  c=t.v[0]>>51; t.v[0]&=M51; t.v[1]+=c;
  { /* final reduction: if t >= p = 2^255-19, subtract p (add 19, drop bit 255) */
    u64 q=(t.v[0]+19)>>51; q=(t.v[1]+q)>>51; q=(t.v[2]+q)>>51; q=(t.v[3]+q)>>51; q=(t.v[4]+q)>>51;
    t.v[0]+=19*q;
    c=t.v[0]>>51; t.v[0]&=M51; t.v[1]+=c; c=t.v[1]>>51; t.v[1]&=M51; t.v[2]+=c;
    c=t.v[2]>>51; t.v[2]&=M51; t.v[3]+=c; c=t.v[3]>>51; t.v[3]&=M51; t.v[4]+=c; t.v[4]&=M51; }
  u64 w[4];
  w[0]=t.v[0]|(t.v[1]<<51);
  w[1]=(t.v[1]>>13)|(t.v[2]<<38);
  w[2]=(t.v[2]>>26)|(t.v[3]<<25);
  w[3]=(t.v[3]>>39)|(t.v[4]<<12);
  for(int i=0;i<4;i++) for(int j=0;j<8;j++) out[8*i+j]=(u8)(w[i]>>(8*j));
}
static void fe255_pow(fe255*r,const fe255*b,const u8 e[32]){
  fe255 acc={{1}},base=*b;
  for(int i=255;i>=0;i--){
    fe255 t; fe255_sq(&t,&acc); acc=t;
    if((e[i>>3]>>(i&7))&1){ fe255_mul(&t,&acc,&base); acc=t; }
  }
  *r=acc;
}
static void x25519(u8 out[32],const u8 k_in[32],const u8 u_in[32]){
  u8 k[32],u[32];
  memcpy(k,k_in,32); memcpy(u,u_in,32);
  k[0]&=248; k[31]&=127; k[31]|=64; u[31]&=127;
  fe255 x1,x2,z2,x3,z3;
  fe255_frombytes(&x1,u);
  memset(&x2,0,sizeof x2); x2.v[0]=1;
  memset(&z2,0,sizeof z2);
  x3=x1;
  memset(&z3,0,sizeof z3); z3.v[0]=1;
  int swap=0;
  for(int t=254;t>=0;t--){
    int kt=(k[t>>3]>>(t&7))&1;
    swap^=kt;
    if(swap){ fe255 tmp; tmp=x2;x2=x3;x3=tmp; tmp=z2;z2=z3;z3=tmp; }
    swap=kt;
    fe255 A,B,AA,BB,E,C,D,DA,CB,t1,t2;
    fe255_add(&A,&x2,&z2); fe255_sub(&B,&x2,&z2);
    fe255_sq(&AA,&A); fe255_sq(&BB,&B); fe255_sub(&E,&AA,&BB);
    fe255_add(&C,&x3,&z3); fe255_sub(&D,&x3,&z3);
    fe255_mul(&DA,&D,&A); fe255_mul(&CB,&C,&B);
    fe255_add(&t1,&DA,&CB); fe255_sq(&x3,&t1);
    fe255_sub(&t2,&DA,&CB); fe255_sq(&t2,&t2); fe255_mul(&z3,&x1,&t2);
    fe255_mul(&x2,&AA,&BB);
    fe255_mul_small(&t1,&E,121665); fe255_add(&t1,&t1,&AA); fe255_mul(&z2,&E,&t1);
  }
  if(swap){ fe255 tmp; tmp=x2;x2=x3;x3=tmp; tmp=z2;z2=z3;z3=tmp; }   /* swap z too */
  static const u8 pm2[32]={0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                           0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f};
  fe255 iz,t;
  fe255_pow(&iz,&z2,pm2);
  fe255_mul(&t,&x2,&iz);
  fe255_tobytes(out,&t);
}

/* ------------------------------------------------------------- DER / ASN.1 */
static int der_tlv(cur_t*c,u8*tag,const u8**body,size_t*len){
  if(c->n<2) return -1;
  *tag=c_u8(c);
  u8 b=c_u8(c);
  size_t l;
  if(b<0x80) l=b;
  else { int nb=b&0x7f; if(nb<1||nb>4||c->n<(size_t)nb) return -1;
    l=0; for(int i=0;i<nb;i++) l=(l<<8)|c_u8(c); }
  const u8*p=c_ptr(c,l);
  if(!p) return -1;
  *body=p; *len=l; return 0;
}
static u8 der_peek(const cur_t*c){ return c->n?c->p[0]:0; }
static int oid_eq(const u8*a,size_t n,const u8*b,size_t m){ return n==m && !memcmp(a,b,n); }

static const u8 OID_RSA_ENC[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
static const u8 OID_RSA_PSS[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0a};
static const u8 OID_SHA256[]={0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01};
static const u8 OID_SHA384[]={0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02};
static const u8 OID_SHA512[]={0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03};
static const u8 OID_SHA256RSA[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
static const u8 OID_SHA384RSA[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0c};
static const u8 OID_SHA512RSA[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0d};
static const u8 OID_EC_PUB[]={0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
static const u8 OID_P256[]={0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const u8 OID_P384[]={0x2b,0x81,0x04,0x00,0x22};
static const u8 OID_ECDSA_SHA256[]={0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
static const u8 OID_ECDSA_SHA384[]={0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x03};
static const u8 OID_ECDSA_SHA512[]={0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x04};
static const u8 OID_SAN[]={0x55,0x1d,0x11};
static const u8 OID_BC[]={0x55,0x1d,0x13};

/* ------------------------------------------------------------- X.509 */
#define PK_NONE 0
#define PK_RSA  1
#define PK_EC   2
#define SIG_RSA 1
#define SIG_RSA_PSS 2
#define SIG_ECDSA 3

typedef struct {
  const u8 *der; size_t derlen;
  const u8 *tbs; size_t tbslen;
  const u8 *issuer;  size_t issuerlen;
  const u8 *subject; size_t subjectlen;
  time_t not_before, not_after;
  int has_bc, is_ca;
  int pk_type;
  bn_t rsa_n, rsa_e;
  int ec_curve; bn_t ec_x, ec_y;
  const u8 *san; size_t sanlen;
  const u8 *sig; size_t siglen;
  int sig_alg; const hash_t *sig_hash; int pss_salt;
} x509_t;

static int days_from_civil(int y,int m,int d){
  y-=m<=2;
  int era=y/400, yoe=y-era*400;
  int doy=(153*(m+(m>2?-3:9))+2)/5+d-1;
  int doe=yoe*365+yoe/4-yoe/100+doy;
  return era*146097+doe-719468;
}
static int dig2(u8 hi,u8 lo){
  if(hi<'0'||hi>'9'||lo<'0'||lo>'9') return -1;
  return (hi-'0')*10+(lo-'0');
}
static time_t der_time(const u8*s,size_t n,u8 tag){
  int y,mo,d,h,mi,se;
  if(tag==0x17 && n>=12){
    y=dig2(s[0],s[1]); if(y<0) return 0;
    y+= y<50?2000:1900;
    mo=dig2(s[2],s[3]); d=dig2(s[4],s[5]); h=dig2(s[6],s[7]); mi=dig2(s[8],s[9]); se=dig2(s[10],s[11]);
  } else if(tag==0x18 && n>=14){
    y=dig2(s[0],s[1])*100+dig2(s[2],s[3]);
    mo=dig2(s[4],s[5]); d=dig2(s[6],s[7]); h=dig2(s[8],s[9]); mi=dig2(s[10],s[11]); se=dig2(s[12],s[13]);
  } else return 0;
  if(y<0||mo<1||mo>12||d<1||d>31||h<0||h>23||mi<0||mi>59||se<0||se>60) return 0;
  return (time_t)days_from_civil(y,mo,d)*86400+h*3600+mi*60+se;
}

static int x509_parse_sigalg(x509_t*c,const u8*body,size_t bl);
static int x509_parse_spki(x509_t*c,const u8*body,size_t bl){
  cur_t sp={body,bl,0};
  u8 tag; const u8*ab; size_t al;
  if(der_tlv(&sp,&tag,&ab,&al)||tag!=0x30) return -1;
  cur_t a={ab,al,0};
  const u8*oid; size_t oidl;
  if(der_tlv(&a,&tag,&oid,&oidl)||tag!=0x06) return -1;
  const u8*kb; size_t kl;
  if(der_tlv(&sp,&tag,&kb,&kl)||tag!=0x03||kl<1||kb[0]!=0) return -1;
  kb++; kl--;
  if(oid_eq(oid,oidl,OID_RSA_ENC,sizeof OID_RSA_ENC)){
    c->pk_type=PK_RSA;
    cur_t k={kb,kl,0}; const u8*ib; size_t il;
    if(der_tlv(&k,&tag,&ib,&il)||tag!=0x30) return -1;
    cur_t seq={ib,il,0};
    if(der_tlv(&seq,&tag,&ib,&il)||tag!=0x02) return -1;
    size_t off=0; while(off<il&&ib[off]==0) off++;
    bn_from_be(&c->rsa_n,ib+off,il-off);
    if(bn_bits(&c->rsa_n)<512) return -1;
    if(der_tlv(&seq,&tag,&ib,&il)||tag!=0x02) return -1;
    bn_from_be(&c->rsa_e,ib,il);
    if(bn_is_zero(&c->rsa_e)||bn_bits(&c->rsa_e)>64) return -1;
  } else if(oid_eq(oid,oidl,OID_EC_PUB,sizeof OID_EC_PUB)){
    c->pk_type=PK_EC;
    const u8*pb; size_t pl;
    if(der_tlv(&a,&tag,&pb,&pl)||tag!=0x06) return -1;
    if(oid_eq(pb,pl,OID_P256,sizeof OID_P256)) c->ec_curve=CURVE_P256;
    else if(oid_eq(pb,pl,OID_P384,sizeof OID_P384)) c->ec_curve=CURVE_P384;
    else return -1;
    if(kl<1||kb[0]!=0x04) return -1;
    size_t fl=curve_by_id(c->ec_curve)->flen;
    if(kl!=1+2*fl) return -1;
    bn_from_be(&c->ec_x,kb+1,fl);
    bn_from_be(&c->ec_y,kb+1+fl,fl);
    if(!ec_on_curve(curve_by_id(c->ec_curve),&c->ec_x,&c->ec_y)) return -1;
  } else return -1;
  return 0;
}

static int x509_parse(x509_t*c,const u8*der,size_t len){
  memset(c,0,sizeof*c);
  c->der=der; c->derlen=len;
  cur_t cc={der,len,0};
  u8 tag; const u8*body; size_t bl;
  if(der_tlv(&cc,&tag,&body,&bl)||tag!=0x30||cc.n!=0) return -1;
  cur_t t={body,bl,0};
  const u8*tbs_start=t.p;
  if(der_tlv(&t,&tag,&body,&bl)||tag!=0x30) return -1;
  c->tbs=tbs_start; c->tbslen=(size_t)(t.p-tbs_start);
  cur_t tb={body,bl,0};
  if(tb.n && der_peek(&tb)==0xA0){ if(der_tlv(&tb,&tag,&body,&bl)) return -1; }
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x02) return -1;             /* serial */
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x30) return -1;             /* sig alg */
  const u8*istart=tb.p;
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x30) return -1;
  c->issuer=istart; c->issuerlen=(size_t)(tb.p-istart);
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x30) return -1;             /* validity */
  { cur_t v={body,bl,0}; const u8*ts; size_t tl; u8 tt;
    if(der_tlv(&v,&tt,&ts,&tl)) return -1;
    c->not_before=der_time(ts,tl,tt);
    if(der_tlv(&v,&tt,&ts,&tl)) return -1;
    c->not_after=der_time(ts,tl,tt);
  }
  const u8*sstart=tb.p;
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x30) return -1;
  c->subject=sstart; c->subjectlen=(size_t)(tb.p-sstart);
  if(der_tlv(&tb,&tag,&body,&bl)||tag!=0x30) return -1;             /* SPKI */
  if(x509_parse_spki(c,body,bl)) return -1;
  while(!tb.err && tb.n){                                           /* extensions */
    if(der_tlv(&tb,&tag,&body,&bl)) break;
    if(tag!=0xA3) continue;
    cur_t ex0={body,bl,0};
    const u8*seqb; size_t seql;
    if(der_tlv(&ex0,&tag,&seqb,&seql)||tag!=0x30) return -1;
    cur_t ex={seqb,seql,0};
    while(!ex.err && ex.n){
      const u8*eb; size_t el;
      if(der_tlv(&ex,&tag,&eb,&el)||tag!=0x30) break;
      cur_t e={eb,el,0};
      const u8*oidb; size_t oidl;
      if(der_tlv(&e,&tag,&oidb,&oidl)||tag!=0x06) break;
      if(e.n && der_peek(&e)==0x01){ const u8*cb; size_t cl; if(der_tlv(&e,&tag,&cb,&cl)) break; }
      if(e.n && der_peek(&e)==0x04){
        const u8*ovb; size_t ovl;
        if(der_tlv(&e,&tag,&ovb,&ovl)) break;
        if(oid_eq(oidb,oidl,OID_SAN,sizeof OID_SAN)){ c->san=ovb; c->sanlen=ovl; }
        else if(oid_eq(oidb,oidl,OID_BC,sizeof OID_BC)){
          cur_t bc={ovb,ovl,0}; const u8*bb; size_t bbl;
          if(!der_tlv(&bc,&tag,&bb,&bbl)&&tag==0x30){
            c->has_bc=1;
            cur_t bs={bb,bbl,0};
            if(bs.n&&der_peek(&bs)==0x01){
              const u8*vb; size_t vl;
              if(!der_tlv(&bs,&tag,&vb,&vl)&&tag==0x01) c->is_ca=vl&&vb[0];
            }
          }
        }
      }
    }
  }
  if(der_tlv(&t,&tag,&body,&bl)||tag!=0x30) return -1;              /* sigAlgorithm */
  if(x509_parse_sigalg(c,body,bl)) return -1;
  if(der_tlv(&t,&tag,&body,&bl)||tag!=0x03) return -1;              /* signature */
  if(bl<2||body[0]!=0) return -1;
  c->sig=body+1; c->siglen=bl-1;
  return 0;
}
static int x509_parse_sigalg(x509_t*c,const u8*body,size_t bl){
  cur_t sa={body,bl,0};
  u8 tag; const u8*ob; size_t ol;
  if(der_tlv(&sa,&tag,&ob,&ol)||tag!=0x06) return -1;
  if(oid_eq(ob,ol,OID_SHA256RSA,sizeof OID_SHA256RSA)){ c->sig_alg=SIG_RSA; c->sig_hash=&H256; }
  else if(oid_eq(ob,ol,OID_SHA384RSA,sizeof OID_SHA384RSA)){ c->sig_alg=SIG_RSA; c->sig_hash=&H384; }
  else if(oid_eq(ob,ol,OID_SHA512RSA,sizeof OID_SHA512RSA)){ c->sig_alg=SIG_RSA; c->sig_hash=&H512; }
  else if(oid_eq(ob,ol,OID_ECDSA_SHA256,sizeof OID_ECDSA_SHA256)){ c->sig_alg=SIG_ECDSA; c->sig_hash=&H256; }
  else if(oid_eq(ob,ol,OID_ECDSA_SHA384,sizeof OID_ECDSA_SHA384)){ c->sig_alg=SIG_ECDSA; c->sig_hash=&H384; }
  else if(oid_eq(ob,ol,OID_ECDSA_SHA512,sizeof OID_ECDSA_SHA512)){ c->sig_alg=SIG_ECDSA; c->sig_hash=&H512; }
  else if(oid_eq(ob,ol,OID_RSA_PSS,sizeof OID_RSA_PSS)){
    c->sig_alg=SIG_RSA_PSS; c->sig_hash=&H256; c->pss_salt=-1;
    if(sa.n && der_peek(&sa)==0x30){
      const u8*pb; size_t pl;
      if(der_tlv(&sa,&tag,&pb,&pl)) return -1;
      cur_t pp={pb,pl,0};
      while(!pp.err&&pp.n){
        const u8*xb; size_t xl;
        if(der_tlv(&pp,&tag,&xb,&xl)) return -1;
        if(tag==0xA0){ cur_t h={xb,xl,0}; const u8*hb; size_t hl;
          if(der_tlv(&h,&tag,&hb,&hl)||tag!=0x30) return -1;
          cur_t hh={hb,hl,0}; const u8*ho; size_t hol;
          if(der_tlv(&hh,&tag,&ho,&hol)||tag!=0x06) return -1;
          if(oid_eq(ho,hol,OID_SHA256,sizeof OID_SHA256)) c->sig_hash=&H256;
          else if(oid_eq(ho,hol,OID_SHA384,sizeof OID_SHA384)) c->sig_hash=&H384;
          else if(oid_eq(ho,hol,OID_SHA512,sizeof OID_SHA512)) c->sig_hash=&H512;
          else return -1;
        } else if(tag==0xA2){ cur_t h={xb,xl,0}; const u8*hb; size_t hl;
          if(der_tlv(&h,&tag,&hb,&hl)||tag!=0x02) return -1;
          long v=0; for(size_t i=0;i<hl;i++) v=(v<<8)|hb[i];
          c->pss_salt=(int)v;
        }
      }
    }
    if(c->pss_salt<0) c->pss_salt=(int)c->sig_hash->hlen;
  }
  else return -1;
  return 0;
}

/* pretty-print a Name (DN) */
static void print_dn(FILE*f,const u8*dn,size_t n){
  cur_t c={dn,n,0};
  u8 tag; const u8*b; size_t bl;
  if(der_tlv(&c,&tag,&b,&bl)||tag!=0x30) return;
  cur_t rdn={b,bl,0};
  int first=1;
  while(!rdn.err&&rdn.n){
    const u8*sb; size_t sl;
    if(der_tlv(&rdn,&tag,&sb,&sl)||tag!=0x31) break;
    cur_t st={sb,sl,0};
    const u8*ab; size_t al;
    if(der_tlv(&st,&tag,&ab,&al)||tag!=0x30) break;
    cur_t at={ab,al,0};
    const u8*oid; size_t oidl; const u8*val; size_t vl;
    if(der_tlv(&at,&tag,&oid,&oidl)||tag!=0x06) break;
    if(der_tlv(&at,&tag,&val,&vl)) break;
    const char*lab="OID";
    if(oidl==3&&oid[0]==0x55&&oid[1]==0x04){
      if(oid[2]==0x03)lab="CN"; else if(oid[2]==0x06)lab="C";
      else if(oid[2]==0x0A)lab="O"; else if(oid[2]==0x0B)lab="OU";
    }
    fprintf(f,"%s%s=",first?"":"/ ",lab);
    fwrite(val,1,vl,f);
    first=0;
  }
}

/* ------------------------------------------------------------- signature primitives */
static int rsa_pubop(const bn_t*n,const bn_t*e,const u8*sig,size_t siglen,u8*out,size_t outlen){
  bn_t s,m;
  bn_from_be(&s,sig,siglen);
  mtls_eprintf( "RSA sig bits=%d, modulus bits=%d, exponent bits=%d\n",
        bn_bits(&s), bn_bits(n), bn_bits(e));
mtls_eprintf( "RSA exponent = ");
for (int i = (bn_bits(e) + 7) / 8 - 1; i >= 0; --i) {
    unsigned byte = (e->l[i / 4] >> ((i % 4) * 8)) & 0xff;
    mtls_eprintf( "%02x", byte);
}
mtls_eprintf( "\n");

  if(bn_cmp(&s,n)>=0) return -1;
  bn_modpow(&m,&s,e,n);
  size_t k=(bn_bits(n)+7)/8;
  if(outlen<k) return -1;
  memset(out,0,outlen);
  bn_to_be(&m,out,k);
  return 0;
}
static int rsa_pkcs1_verify(const bn_t*n,const bn_t*e,const hash_t*h,
                            const u8 digest[],const u8*sig,size_t siglen){
  size_t k=(bn_bits(n)+7)/8;
  if(siglen!=k) return -1;
  u8 em[512];
  if(rsa_pubop(n,e,sig,siglen,em,sizeof em)) return -1;
  mtls_eprintf( "RSA EM first 16 bytes: ");
for (int i = 0; i < 16; i++)
    mtls_eprintf( "%02x", em[i]);
mtls_eprintf( "\n");
  static const u8 pre256[]={0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
  static const u8 pre384[]={0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30};
  static const u8 pre512[]={0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40};
  const u8*pre; size_t plen;
  if(h==&H256){pre=pre256;plen=19;} else if(h==&H384){pre=pre384;plen=19;} else {pre=pre512;plen=19;}
  size_t tlen=plen+h->hlen;
  if(k<tlen+11) return -1;
  if(em[0]!=0||em[1]!=1) return -1;
  size_t ps=k-tlen-3;
  for(size_t i=0;i<ps;i++) if(em[2+i]!=0xff) return -1;
  if(em[2+ps]!=0) return -1;
  if(memcmp(em+3+ps,pre,plen)) return -1;
  if(memcmp(em+3+ps+plen,digest,h->hlen)) return -1;
  return 0;
}
static void mgf1(const hash_t*h,const u8*seed,size_t slen,u8*out,size_t outlen){
  u8 cnt[4],tmp[MAXHASH];
  size_t off=0;
  for(u32 cc=0;off<outlen;cc++){
    put_be32(cnt,cc);
    hash_two(h,seed,slen,cnt,4,tmp);
    size_t n=outlen-off<h->hlen?outlen-off:h->hlen;
    memcpy(out+off,tmp,n); off+=n;
  }
}
static int rsa_pss_verify(const bn_t*n,const bn_t*e,const hash_t*h,int saltlen,
                          const u8 digest[],const u8*sig,size_t siglen){
  size_t k=(bn_bits(n)+7)/8;
  size_t emLen=(bn_bits(n)-1+7)/8;
  if(siglen!=k||k<2) return -1;
  u8 full[512],em[512];
  if(rsa_pubop(n,e,sig,siglen,full,sizeof full)) return -1;
  memcpy(em,full+k-emLen,emLen);
  size_t hlen=h->hlen;
  if(emLen<hlen+saltlen+2) return -1;
  if(em[emLen-1]!=0xbc) return -1;
  u8*maskedDB=em; size_t dblen=emLen-hlen-1;
  u8*H=em+dblen;
  size_t emBits=bn_bits(n)-1;
  int topbits=8*emLen-(int)emBits;
  if(topbits&&(em[0]>>(8-topbits))) return -1;
  u8 db[512],mask[512];
  mgf1(h,H,hlen,mask,dblen);
  for(size_t i=0;i<dblen;i++) db[i]=maskedDB[i]^mask[i];
  if(topbits) db[0]&=0xff>>(topbits);
  size_t zeros=dblen-saltlen-1;
  for(size_t i=0;i<zeros;i++) if(db[i]) return -1;
  if(db[zeros]!=0x01) return -1;
  u8 mp[8+MAXHASH+256];
  memset(mp,0,8);
  memcpy(mp+8,digest,hlen);
  memcpy(mp+8+hlen,db+zeros+1,saltlen);
  u8 h2[MAXHASH];
  hash_once(h,mp,8+hlen+saltlen,h2);
  return memcmp(h2,H,hlen)?-1:0;
}
static int ecdsa_verify(const x509_t*issuer,const hash_t*h,const u8 msg_digest[],
                        const u8*sig,size_t siglen){
  if(issuer->pk_type!=PK_EC) return -1;
  const curve_t*c=curve_by_id(issuer->ec_curve);
  cur_t sc={sig,siglen,0};
  u8 tag; const u8*b; size_t bl;
  if(der_tlv(&sc,&tag,&b,&bl)||tag!=0x30||sc.n!=0) return -1;
  cur_t rs={b,bl,0};
  const u8*rb; size_t rl; const u8*sb; size_t sl;
  if(der_tlv(&rs,&tag,&rb,&rl)||tag!=0x02) return -1;
  if(der_tlv(&rs,&tag,&sb,&sl)||tag!=0x02||rs.n) return -1;
  while(rl&&rb[0]==0){rb++;rl--;}
  while(sl&&sb[0]==0){sb++;sl--;}
  bn_t r,s;
  bn_from_be(&r,rb,rl); bn_from_be(&s,sb,sl);
  if(bn_is_zero(&r)||bn_is_zero(&s)) return -1;
  if(bn_cmp(&r,&c->n)>=0||bn_cmp(&s,&c->n)>=0) return -1;
  bn_t z;
  bn_from_be(&z,msg_digest,h->hlen);
  int nbits=bn_bits(&c->n);
  if((int)(h->hlen*8)>nbits) bn_shr(&z,(int)(h->hlen*8)-nbits);
  mont_ctx cn; mont_init(&cn,&c->n);
  bn_t w,u1,u2;
  bn_modinv(&w,&s,&c->n);
  bn_modmul_c(&cn,&z,&w,&u1);
  bn_modmul_c(&cn,&r,&w,&u2);
  mont_ctx cp; mont_init(&cp,&c->p);
  ec_pt G={c->gx,c->gy,0},Q={issuer->ec_x,issuer->ec_y,0},R1,R2,R;
  ec_mul(&cp,&c->p,&R1,&G,&u1);
  ec_mul(&cp,&c->p,&R2,&Q,&u2);
  ec_add(&cp,&c->p,&R,&R1,&R2);
  if(R.inf) return -1;
  bn_t vx=R.x;
  if(bn_cmp(&vx,&c->n)>=0) bn_sub(&vx,&c->n);
  return bn_cmp(&vx,&r)==0?0:-1;
}
/* verify child's signature using issuer's public key */
static int x509_check_sig(const x509_t*child,const x509_t*issuer){
  u8 digest[MAXHASH];
  hash_once(child->sig_hash,child->tbs,child->tbslen,digest);
  switch(child->sig_alg){
    case SIG_RSA:
    	mtls_eprintf(
    "DEBUG cert signature: alg=%d hash_len=%zu "
    "issuer_pk_type=%d sig_len=%zu issuer_bits=%d\n",
    child->sig_alg,
    child->sig_hash->hlen,
    issuer->pk_type,
    child->siglen,
    bn_bits(&issuer->rsa_n));
      if(issuer->pk_type!=PK_RSA) return -1;
      return rsa_pkcs1_verify(&issuer->rsa_n,&issuer->rsa_e,child->sig_hash,digest,child->sig,child->siglen);
    case SIG_RSA_PSS:
      if(issuer->pk_type!=PK_RSA) return -1;
      return rsa_pss_verify(&issuer->rsa_n,&issuer->rsa_e,child->sig_hash,child->pss_salt,digest,child->sig,child->siglen);
    case SIG_ECDSA:
      return ecdsa_verify(issuer,child->sig_hash,digest,child->sig,child->siglen);
  }
  return -1;
}

/* ------------------------------------------------------------- CA store + chain */
static x509_t TRUST[MAX_TRUST];
static int NTRUST=0;
static u8 *trust_pool=NULL; static size_t trust_pool_sz=0, trust_pool_used=0;

static void load_ca_file(const char*path){
  if(NTRUST) return;                              /* already loaded */
  FILE*f=fopen(path,"rb");
  if(!f) die("cannot open CA file %s",path);
  fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
  char*pem=(char*)xmalloc(sz+1);
  if(fread(pem,1,sz,f)!=(size_t)sz) die("short read on %s",path);
  pem[sz]=0; fclose(f);
  trust_pool_sz=(size_t)sz; trust_pool=(u8*)xmalloc(trust_pool_sz);
  const char*s=pem;
  while((s=strstr(s,"-----BEGIN CERTIFICATE-----"))){
    s+=27;
    const char*e=strstr(s,"-----END CERTIFICATE-----");
    if(!e) break;
    if(trust_pool_used+(e-s)>trust_pool_sz) break;
    size_t dl=b64_decode(s,e-s,trust_pool+trust_pool_used);
    u8*der=trust_pool+trust_pool_used;
    trust_pool_used+=dl;
    if(NTRUST<MAX_TRUST && x509_parse(&TRUST[NTRUST],der,dl)==0) NTRUST++;
    s=e;
  }
  free(pem);
  mtls_log("loaded %d trusted root certificate(s) from %s",NTRUST,path);
  if(!NTRUST) die("no valid certificates found in %s",path);
}
static const char*ca_candidates[]={
  "/etc/ssl/certs/ca-certificates.crt",
  "/etc/pki/tls/certs/ca-bundle.crt",
  "/etc/ssl/ca-bundle.pem",
  "/etc/pki/tls/cacert.pem",
  "/etc/ssl/cert.pem",
  "/etc/ssl/certs.pem",
  "/usr/local/share/certs/ca-root-nss.crt",
  NULL};
static int dn_eq(const u8*a,size_t an,const u8*b,size_t bn){ return an==bn&&!memcmp(a,b,an); }

static int host_label_match(const char*pat,size_t plen,const char*host){
  size_t hl=strlen(host);
  if(plen==hl){
    for(size_t i=0;i<hl;i++)
      if(tolower((unsigned char)pat[i])!=tolower((unsigned char)host[i])) return 0;
    return 1;
  }
  if(plen>2&&pat[0]=='*'&&pat[1]=='.'){
    const char*dot=strchr(host,'.');
    if(!dot||dot==host) return 0;
    size_t tail=hl-(dot-host);
    if(tail!=plen-1) return 0;
    for(size_t i=0;i<tail;i++)
      if(tolower((unsigned char)pat[1+i])!=tolower((unsigned char)dot[i])) return 0;
    return 1;
  }
  return 0;
}
static int check_hostname(const x509_t*leaf,const char*host){
  if(!leaf->san) return 0;
  cur_t c={leaf->san,leaf->sanlen,0};
  u8 tag; const u8*b; size_t bl;
  if(der_tlv(&c,&tag,&b,&bl)||tag!=0x30) return 0;
  cur_t g={b,bl,0};
  while(!g.err&&g.n){
    const u8*nb; size_t nl;
    if(der_tlv(&g,&tag,&nb,&nl)) break;
    if(tag==0x82 && host_label_match((const char*)nb,nl,host)) return 1;
  }
  return 0;
}
static void verify_chain(x509_t*chain,int nchain,const char*host){
  time_t now=time(NULL);
  x509_t*leaf=&chain[0];
  if(leaf->not_before&&now<leaf->not_before) die("leaf certificate not yet valid");
  if(leaf->not_after&&now>leaf->not_after)  die("leaf certificate expired");
  if(!check_hostname(leaf,host)) die("hostname '%s' does not match certificate SANs",host);
  int used[MAX_CHAIN]={0};
  x509_t*cur=leaf;
  for(int depth=0;depth<8;depth++){
    /* anchor? */
    for(int i=0;i<NTRUST;i++){
      if(dn_eq(TRUST[i].subject,TRUST[i].subjectlen,cur->issuer,cur->issuerlen)){
        if(x509_check_sig(cur,&TRUST[i])==0){
          mtls_log("chain OK (%d cert(s) from server, anchor: %s)",nchain,TRUST[i].subject?"trusted root":"?");
          return;
        }
      }
    }
    /* provided intermediate? */
    x509_t*next=NULL; int ni=-1;
    for(int i=1;i<nchain;i++){
      if(!used[i]&&dn_eq(chain[i].subject,chain[i].subjectlen,cur->issuer,cur->issuerlen)){
        next=&chain[i]; used[i]=1; ni=i; break;
      }
    }
    if(!next) die("incomplete certificate chain (missing issuer of cert %d)",depth);
    if(next->has_bc&&!next->is_ca) die("issuer cert %d is not a CA",ni);
    if(next->not_before&&now<next->not_before) die("chain cert %d not yet valid",ni);
    if(next->not_after&&now>next->not_after) die("chain cert %d expired",ni);
    if(x509_check_sig(cur,next)) die("bad signature in chain at cert %d",depth);
    cur=next;
  }
  die("certificate chain too long");
}

/* ------------------------------------------------------------- TLS session */
typedef struct { u16 id; const char*name; const hash_t*prf; int keylen; } suite_t;
static const suite_t SUITES[]={
  {0xC02B,"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",&H256,16},
  {0xC02F,"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",&H256,16},
  {0xC02C,"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",&H384,32},
  {0xC030,"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",&H384,32},
};
#define NSUITES (int)(sizeof SUITES/sizeof SUITES[0])

typedef struct {
  int fd;
  const char*host;
  int insecure;
  buf_t hs;                     /* transcript */
  buf_t rx;                     /* pending handshake stream */
  u8 cr[32],sr[32],master[48];
  const suite_t*suite;
  int curve;
  u8 cwk[32],swk[32],civ[4],siv[4];
  aes_ctx ca,sa; u8 cH[16],sH[16];
  u64 cseq,sseq;
  int cenc,senc,got_ccs;
  u8 recbuf[MAX_REC];
  x509_t chain[MAX_CHAIN]; int nchain;
  u8 *cert_body;                /* backing storage for parsed x509_t slices */
  /* library additions: everything a connection owns, so it can be freed on close / on error */
  u8 app_resid[MAX_REC]; size_t app_len, app_off;   /* app data read but not yet returned */
  void *owned[16]; int nowned;                      /* handshake allocations not yet freed */
  char hostbuf[256];
} tls_t;
static void *t_own(tls_t*t,void*p){
  if(t->nowned<(int)(sizeof t->owned/sizeof t->owned[0])) t->owned[t->nowned++]=p;
  return p;
}
static void t_free(tls_t*t,void*p){
  if(!p) return;
  for(int i=0;i<t->nowned;i++) if(t->owned[i]==p){ t->owned[i]=t->owned[--t->nowned]; break; }
  free(p);
}

static void hs_note(tls_t*t,const u8*d,size_t n){ buf_put(&t->hs,d,n); }

static int sock_send_all(int fd,const u8*p,size_t n){
  size_t off=0;
  while(off<n){
    ssize_t r=send(fd,p+off,n-off,MTLS_SEND_FLAGS);
    if(r<=0){ if(errno==EINTR) continue; return -1; }
    off+=r;
  }
  return 0;
}
static int sock_recv_all(int fd,u8*p,size_t n){
  size_t off=0;
  while(off<n){
    ssize_t r=recv(fd,p+off,n-off,0);
    if(r==0) return -1;
    if(r<0){ if(errno==EINTR) continue; return -1; }
    off+=r;
  }
  return 0;
}
static int tls_send_record(tls_t*t,int type,const u8*data,size_t len){
  u8 hdr[5],buf[MAX_REC];
  size_t plen;
  if(t->cenc && (type==21||type==22||type==23)){
    u8 aad[13],nonce[12],tag[16];
    put_be64(aad,t->cseq); aad[8]=type; aad[9]=3; aad[10]=3; put_be16(aad+11,len);
    memcpy(nonce,t->civ,4); put_be64(nonce+4,t->cseq);
    u8*body=buf+8;
    gcm_crypt(&t->ca,t->cH,nonce,aad,13,data,len,body,tag);
    memcpy(buf,nonce+4,8);
    memcpy(buf+8+len,tag,16);
    plen=8+len+16;
    t->cseq++;
  } else {
    memcpy(buf,data,len); plen=len;
  }
  hdr[0]=type; hdr[1]=3; hdr[2]=3; put_be16(hdr+3,plen);
  if(sock_send_all(t->fd,hdr,5)) return -1;
  return sock_send_all(t->fd,buf,plen);
}
static int tls_send_hs(tls_t*t,int mtype,const u8*body,size_t len){
  u8*msg=(u8*)xmalloc(4+len);
  msg[0]=mtype; put_be24(msg+1,(u32)len); memcpy(msg+4,body,len);
  hs_note(t,msg,4+len);
  int rc=0;
  for(size_t off=0;off<4+len && !rc;off+=16384){   /* records carry at most 16 KB */
    size_t n=4+len-off; if(n>16384) n=16384;
    rc=tls_send_record(t,22,msg+off,n);
  }
  free(msg);
  return rc;
}
static const char*alert_name(u8 d){
  switch(d){
    case 0:return"close_notify"; case 10:return"unexpected_message";
    case 20:return"bad_record_mac"; case 40:return"handshake_failure";
    case 42:return"bad_certificate"; case 43:return"unsupported_certificate";
    case 44:return"certificate_revoked"; case 45:return"certificate_expired";
    case 46:return"certificate_unknown"; case 47:return"illegal_parameter";
    case 48:return"unknown_ca"; case 49:return"access_denied";
    case 50:return"decode_error"; case 51:return"decrypt_error";
    case 70:return"protocol_version"; case 71:return"insufficient_security";
    case 80:return"internal_error"; case 86:return"inappropriate_fallback";
    case 90:return"user_canceled"; case 112:return"unrecognized_name";
    default:return"?";
  }
}
/* read one record; decrypt if needed. type<0 => EOF */
static int tls_read_record(tls_t*t,int*type,u8**out,size_t*olen){
  u8 hdr[5];
  if(sock_recv_all(t->fd,hdr,5)) return -1;
  *type=hdr[0];
  size_t len=(hdr[3]<<8)|hdr[4];
  if(len>MAX_REC) die("oversized record");
  if(sock_recv_all(t->fd,t->recbuf,len)) return -1;
  if(t->senc && (*type==21||*type==22||*type==23)){
    if(len<24) die("short encrypted record");
    size_t plen=len-24;
    u8 aad[13],nonce[12];
    put_be64(aad,t->sseq); aad[8]=*type; aad[9]=hdr[1]; aad[10]=hdr[2]; put_be16(aad+11,plen);
    memcpy(nonce,t->siv,4); memcpy(nonce+4,t->recbuf,8);
    if(gcm_decrypt(&t->sa,t->sH,nonce,aad,13,t->recbuf+8,plen,t->recbuf,t->recbuf+8+plen))
      die("GCM authentication failed (record corrupted or keys wrong)");
    t->sseq++;
    *olen=plen;
  } else {
    *olen=len;
  }
  *out=t->recbuf;
  return 0;
}
/* pull one complete handshake message */
static int tls_get_hs(tls_t*t,u8*mtype,u8**body,size_t*blen){
  for(;;){
    if(t->rx.len>=4){
      size_t need=4+(((size_t)t->rx.p[1]<<16)|((size_t)t->rx.p[2]<<8)|t->rx.p[3]);
      if(t->rx.len>=need){
        *mtype=t->rx.p[0];
        *blen=need-4;
        u8*m=(u8*)t_own(t,xmalloc(*blen ? *blen : 1));
        memcpy(m,t->rx.p+4,*blen);
        buf_consume(&t->rx,need);
        *body=m;
        return 0;
      }
    }
    int type; u8*p; size_t n;
    if(tls_read_record(t,&type,&p,&n)) return -1;
    if(type==22){ hs_note(t,p,n); buf_put(&t->rx,p,n); }
    else if(type==20){ t->got_ccs=1; t->senc=1; } // <--- Added t->senc=1 here
    else if(type==21){
      if(n>=2) mtls_log("TLS alert from server: [%s] %s",p[0]==2?"fatal":"warning",alert_name(p[1]));
      return -1;
    }
    else return -1;
  }
}

static void ecdhe_keypair(tls_t*t,u8 priv[48],u8*pub,size_t*publen){
  rnd_bytes(priv,48);
  if(t->curve==0x001D){
    *publen=32;
    u8 base[32]={9};
    x25519(pub,priv,base);
  } else {
    const curve_t*c=curve_by_id(t->curve==0x0017?CURVE_P256:CURVE_P384);
    bn_t k;
    for(int tries=0;tries<32;tries++){
      bn_from_be(&k,priv,c->flen);
      if(!bn_is_zero(&k)&&bn_cmp(&k,&c->n)<0) break;
      rnd_bytes(priv,48);
    }
    mont_ctx cp; mont_init(&cp,&c->p);
    ec_pt G={c->gx,c->gy,0},R;
    ec_mul(&cp,&c->p,&R,&G,&k);
    pub[0]=0x04;
    bn_to_be(&R.x,pub+1,c->flen);
    bn_to_be(&R.y,pub+1+c->flen,c->flen);
    *publen=1+2*c->flen;
  }
}
static size_t ecdhe_shared(tls_t*t,const u8 priv[48],const u8*spub,size_t splen,u8*out){
  if(t->curve==0x001D){
    if(splen!=32) die("bad x25519 server key");
    x25519(out,priv,spub);
    return 32;
  }
  const curve_t*c=curve_by_id(t->curve==0x0017?CURVE_P256:CURVE_P384);
  if(splen!=1+2*c->flen||spub[0]!=0x04) die("bad ECDHE server point");
  bn_t x,y;
  bn_from_be(&x,spub+1,c->flen);
  bn_from_be(&y,spub+1+c->flen,c->flen);
  if(!ec_on_curve(c,&x,&y)) die("server ECDHE point not on curve");
  bn_t k; bn_from_be(&k,priv,c->flen);
  mont_ctx cp; mont_init(&cp,&c->p);
  ec_pt Q={x,y,0},R;
  ec_mul(&cp,&c->p,&R,&Q,&k);
  if(R.inf) die("degenerate ECDHE point");
  bn_to_be(&R.x,out,c->flen);
  return c->flen;
}
/* verify the ServerKeyExchange signature with the leaf key */
static int ske_verify_sig(const x509_t*leaf,int halg,int salg,
                          const u8*sig,size_t siglen,
                          const u8*msg,size_t msglen){
  const hash_t*h = halg==4?&H256:halg==5?&H384:halg==6?&H512:NULL;
  if(!h) return -1;
  u8 digest[MAXHASH];
  hash_once(h,msg,msglen,digest);
  mtls_eprintf( "SKE digest: ");
for (size_t i = 0; i < h->hlen; i++)
    mtls_eprintf( "%02x", digest[i]);
mtls_eprintf( "\n");
  if(salg==1) return rsa_pkcs1_verify(&leaf->rsa_n,&leaf->rsa_e,h,digest,sig,siglen);
  if(salg==3) return ecdsa_verify(leaf,h,digest,sig,siglen);
  if(salg==8) return rsa_pss_verify(&leaf->rsa_n,&leaf->rsa_e,h,(int)h->hlen,digest,sig,siglen);
  return -1;
}

static void tls_handshake(tls_t*t){
  memset(&t->chain,0,sizeof t->chain);
  /* ---- ClientHello ---- */
  u8 msg[1024]; size_t n=0;
  msg[n++]=3; msg[n++]=3;
  rnd_bytes(t->cr,32); memcpy(msg+n,t->cr,32); n+=32;
  msg[n++]=32; rnd_bytes(msg+n,32); n+=32;
  put_be16(msg+n,NSUITES*2); n+=2;
  for(int i=0;i<NSUITES;i++){ put_be16(msg+n,SUITES[i].id); n+=2; }
  msg[n++]=1; msg[n++]=0;
  size_t extlen_pos=n; n+=2;
  { /* SNI */
    size_t hl=strlen(t->host);
    put_be16(msg+n,0x0000); n+=2;
    put_be16(msg+n,(u16)(hl+5)); n+=2;
    put_be16(msg+n,(u16)(hl+3)); n+=2;
    msg[n++]=0;
    put_be16(msg+n,(u16)hl); n+=2;
    memcpy(msg+n,t->host,hl); n+=hl;
  }
  { /* supported_groups: x25519, secp256r1, secp384r1 */
    put_be16(msg+n,0x000A); n+=2; put_be16(msg+n,8); n+=2;
    put_be16(msg+n,6); n+=2;
    put_be16(msg+n,0x001D); n+=2; put_be16(msg+n,0x0017); n+=2; put_be16(msg+n,0x0018); n+=2;
  }
  { /* supported_versions */
    put_be16(msg+n,0x002B); n+=2; // Extension type 43
    put_be16(msg+n,3); n+=2;      // Total extension data length = 3
    msg[n++]=2;                   // SupportedVersions list length = 2
    put_be16(msg+n,0x0303); n+=2; // TLS 1.2
  }
  { /* ALPN: Advertise HTTP/1.1 */
    put_be16(msg+n,0x0010); n+=2; // Extension type 16
    put_be16(msg+n,11); n+=2;     // Total extension data length = 11
    put_be16(msg+n,9); n+=2;      // ProtocolNameList length = 9
    msg[n++]=8;                   // ProtocolName length = 8
    memcpy(msg+n,"http/1.1",8); n+=8;
  }
    { /* ec_point_formats: uncompressed */
    put_be16(msg+n,0x000B); n+=2; put_be16(msg+n,2); n+=2;
    msg[n++]=1; msg[n++]=0;
  }
  { /* signature_algorithms */
static const u16 sa[]={
    0x0403,0x0503,0x0401,0x0501,0x0601
};

    put_be16(msg+n,0x000D); n+=2;
    put_be16(msg+n,(u16)(2+2*(int)(sizeof sa/2))); n+=2;
    put_be16(msg+n,(u16)(2*(int)(sizeof sa/2))); n+=2;
    for(size_t i=0;i<sizeof sa/2;i++){ put_be16(msg+n,sa[i]); n+=2; }
  }
  { /* renegotiation_info (empty) */
    put_be16(msg+n,0xFF01); n+=2; put_be16(msg+n,1); n+=2; msg[n++]=0;
  }
  put_be16(msg+extlen_pos,(u16)(n-extlen_pos-2));
  tls_send_hs(t,1,msg,n);
  mtls_log("ClientHello sent (%zu bytes, SNI=%s)",n,t->host);

  /* ---- server flight ---- */
  int got_cert=0,got_ske=0,got_shd=0;
  u8 ske_curve=0; const u8*ske_pub=NULL; size_t ske_publen=0;
  int ske_halg=0,ske_salg=0; const u8*ske_sig=NULL; size_t ske_siglen=0;
  u8 ske_pk_keep[256], ske_sig_keep[1024];        /* SKE key + signature, kept until verified */

  while(!got_shd){
    u8 mt,*body; size_t bl;
    if(tls_get_hs(t,&mt,&body,&bl)) die("handshake aborted by server before completion");
    if(mt==2){                                    /* ServerHello */
      cur_t c={body,bl,0};
      u16 ver=c_u16(&c);
      if(ver==0x0304) die("server only supports TLS 1.3 (this client is 1.2-only)");
      if(ver!=0x0303) die("server offered unsupported version %04x",ver);
      const u8*sr=c_ptr(&c,32); if(!sr) die("short ServerHello");
      memcpy(t->sr,sr,32);
      u8 sl=c_u8(&c); if(!c_ptr(&c,sl)) die("short ServerHello");
      u16 cs=c_u16(&c);
      t->suite=NULL;
      for(int i=0;i<NSUITES;i++) if(SUITES[i].id==cs){ t->suite=&SUITES[i]; break; }
      if(!t->suite) die("server chose cipher %04x we did not offer",cs);
      c_u8(&c);
      mtls_log("ServerHello: cipher %s",t->suite->name);
      t_free(t,body);
    } else if(mt==11){                            /* Certificate */
      cur_t c={body,bl,0};
      u32 total=c_u24(&c);
      if(total!=c.n) die("bad Certificate message");
      t->nchain=0;
      while(c.n&&t->nchain<MAX_CHAIN){
        u32 cl=c_u24(&c);
        const u8*der=c_ptr(&c,cl);
        if(!der) die("bad cert entry");
        if(x509_parse(&t->chain[t->nchain],der,cl)){
          mtls_log("warning: could not parse cert #%d, skipping",t->nchain+1);
          continue;
        }
        t->nchain++;
      }
      if(!t->nchain) die("no parsable certificates from server");
      got_cert=1;
      if(t->cert_body) t_free(t,t->cert_body);
      t->cert_body=body;         /* x509_t members reference slices inside body */
      mtls_log("received %d certificate(s):",t->nchain);
      if(mtls_logfp) for(int i=0;i<t->nchain;i++){
        mtls_eprintf("    [%d] subject: ",i);
        print_dn(mtls_logfp,t->chain[i].subject,t->chain[i].subjectlen);
        mtls_eprintf("\n        issuer:  ");
        print_dn(mtls_logfp,t->chain[i].issuer,t->chain[i].issuerlen);
        mtls_eprintf("\n");
      }
      /* body retained in t->cert_body until handshake verification finishes */
    } else if(mt==12){                            /* ServerKeyExchange */
      cur_t c={body,bl,0};
      u8 ctype=c_u8(&c);
      u16 nc=c_u16(&c);
      if(ctype!=3) die("unsupported curve type");
      ske_curve=(u8)nc;
      if(ske_curve!=0x1D&&ske_curve!=0x17&&ske_curve!=0x18)
        die("server chose unsupported group %02x",ske_curve);
      ske_publen=c_u8(&c);
      ske_pub=c_ptr(&c,ske_publen);
      if(!ske_pub) die("short SKE");
      ske_halg=c_u8(&c); ske_salg=c_u8(&c);
      ske_siglen=c_u16(&c);
      ske_sig=c_ptr(&c,ske_siglen);
      if(!ske_sig) die("short SKE sig");
      got_ske=1;
      /* keep body alive until verified: copy params */
      u8 pkcopy[256],sigcopy[1024],paramcopy[1+2+1+256];
      if(ske_publen>sizeof pkcopy||ske_siglen>sizeof sigcopy) die("SKE too big");
      memcpy(ske_pk_keep,ske_pub,ske_publen); ske_pub=ske_pk_keep;
      memcpy(ske_sig_keep,ske_sig,ske_siglen); ske_sig=ske_sig_keep; (void)pkcopy; (void)sigcopy;
      size_t pl=0;
      paramcopy[pl++]=3; paramcopy[pl++]=0; paramcopy[pl++]=ske_curve;
      paramcopy[pl++]=(u8)ske_publen; memcpy(paramcopy+pl,ske_pub,ske_publen); pl+=ske_publen;
      (void)pl;
      t_free(t,body);
    } else if(mt==13){                            /* CertificateRequest */
      mtls_log("server requested a client certificate; will send empty Certificate");
      t->got_ccs=1;                               /* (reused here as "cert requested" flag) */
      t_free(t,body);
    } else if(mt==14){                            /* ServerHelloDone */
      got_shd=1;
      t_free(t,body);
    } else {
      mtls_log("skipping handshake message type %d",mt);
      t_free(t,body);
    }
  }

  if(!got_cert) die("server sent no Certificate");
  if(!got_ske)  die("server sent no ServerKeyExchange (all offered ciphers are ECDHE)");
  t->curve=ske_curve;

  if(t->insecure) mtls_log("WARNING: certificate validation DISABLED (-k)");
  else verify_chain(t->chain,t->nchain,t->host);

  { /* verify the SKE signature over: client_random || server_random || curve params || pubkey */
    u8 sm[32+32+4+256];
    size_t smn=0;
    memcpy(sm,t->cr,32); smn+=32;
    memcpy(sm+smn,t->sr,32); smn+=32;
    sm[smn++]=3; sm[smn++]=0; sm[smn++]=ske_curve; sm[smn++]=(u8)ske_publen;
    memcpy(sm+smn,ske_pub,ske_publen); smn+=ske_publen;
    
    mtls_eprintf( "SKE hash alg=%u, signature alg=%u\n",
        ske_halg, ske_salg);
mtls_eprintf( "SKE curve=%02x, public key length=%zu, signature length=%zu\n",
        ske_curve, ske_publen, ske_siglen);
mtls_eprintf( "Leaf RSA modulus bits=%d, exponent bits=%d\n",
        bn_bits(&t->chain[0].rsa_n),
        bn_bits(&t->chain[0].rsa_e));

mtls_eprintf( "SKE signed message length=%zu\n", smn);
mtls_eprintf( "SKE signed message first 16 bytes: ");
for (int i = 0; i < 16; i++)
    mtls_eprintf( "%02x", sm[i]);
mtls_eprintf( "\n");

    if(ske_verify_sig(&t->chain[0],ske_halg,ske_salg,ske_sig,ske_siglen,sm,smn))
      die("ServerKeyExchange signature verification FAILED");
    mtls_log("SKE signature OK (%s)",ske_salg==1?"RSA":ske_salg==3?"ECDSA":ske_salg==8?"RSA-PSS":"?");
  }

  /* ---- ECDHE ---- */
  u8 priv[48],pub[256],pms[64];
  size_t publen,pmslen;
  ecdhe_keypair(t,priv,pub,&publen);
  pmslen=ecdhe_shared(t,priv,ske_pub,ske_publen,pms);

  if(t->got_ccs){                                 /* empty Certificate, if one was requested */
    tls_send_hs(t,11,(const u8*)"\x00\x00\x00",3);
    t->got_ccs=0;
  }
  {
    u8 cke[1+256];
    cke[0]=(u8)publen;
    memcpy(cke+1,pub,publen);
    tls_send_hs(t,16,cke,1+publen);               /* ClientKeyExchange */
  }

  /* ---- key schedule ---- */
  {
    u8 seed[64],kseed[64],kblock[2*32+8];
    memcpy(seed,t->cr,32); memcpy(seed+32,t->sr,32);
    prf(t->suite->prf,pms,pmslen,"master secret",seed,64,t->master,48);
    memcpy(kseed,t->sr,32); memcpy(kseed+32,t->cr,32);
    prf(t->suite->prf,t->master,48,"key expansion",kseed,64,kblock,2*t->suite->keylen+8);
    memcpy(t->cwk,kblock,t->suite->keylen);
    memcpy(t->swk,kblock+t->suite->keylen,t->suite->keylen);
    memcpy(t->civ,kblock+2*t->suite->keylen,4);
    memcpy(t->siv,kblock+2*t->suite->keylen+4,4);
    memset(pms,0,sizeof pms); memset(priv,0,sizeof priv); memset(kblock,0,sizeof kblock);
    aes_setkey(&t->ca,t->cwk,8*t->suite->keylen);
    aes_setkey(&t->sa,t->swk,8*t->suite->keylen);
    u8 z16[16]; memset(z16,0,16);
    aes_enc(&t->ca,z16,t->cH);                    /* GCM hash subkey H = E_K(0^128) */
    aes_enc(&t->sa,z16,t->sH);
  }
  mtls_log("keys derived: %d-bit AES-GCM, PRF %s",8*t->suite->keylen,
       t->suite->prf==&H384?"SHA-384":"SHA-256");

  /* ---- ChangeCipherSpec + Finished ---- */
  tls_send_record(t,20,(const u8*)"\x01",1);
  t->cenc=1;
  {
    u8 th[64],vh[12];
    hash_once(t->suite->prf,t->hs.p,t->hs.len,th);
    prf(t->suite->prf,t->master,48,"client finished",th,t->suite->prf->hlen,vh,12);
    tls_send_hs(t,20,vh,12);
  }

  /* ---- server CCS + Finished (skip optional NewSessionTicket) ---- */
  for(;;){
    u8 mt,*body; size_t bl;
    if(tls_get_hs(t,&mt,&body,&bl)) die("handshake failed before server Finished");
    if(mt==4){ t_free(t,body); continue; }            /* NewSessionTicket: ignored */
    if(mt!=20) die("expected Finished, got handshake type %d",mt);
    if(bl!=12) die("bad Finished length");
    u8 th[64],vh[12];
    /* transcript hash excludes the Finished message itself (it was already appended) */
    hash_once(t->suite->prf,t->hs.p,t->hs.len-(4+bl),th);
    prf(t->suite->prf,t->master,48,"server finished",th,t->suite->prf->hlen,vh,12);
    if(memcmp(body,vh,12)) die("server Finished verify FAILED");
    t_free(t,body);
    break;
  }
  mtls_log("TLS handshake complete");
  t_free(t,t->cert_body);
  t->cert_body=NULL;
}

/* ------------------------------------------------------------- app data I/O */

static int tls_write(tls_t*t,const void*d,size_t n){
  return tls_send_record(t,23,(const u8*)d,n);
}
/* >0 bytes, 0 = EOF/close_notify, -1 error */
static int tls_read(tls_t*t,u8*out,size_t cap){
  if(t->app_len){
    size_t n=t->app_len<cap?t->app_len:cap;
    memcpy(out,t->app_resid+t->app_off,n);
    t->app_off+=n; t->app_len-=n;
    if(!t->app_len) t->app_off=0;
    return (int)n;
  }
  for(;;){
    int type; u8*p; size_t n;
    if(tls_read_record(t,&type,&p,&n)) return -1;
    if(type==23){
      if(n<=cap){ memcpy(out,p,n); return (int)n; }
      memcpy(out,p,cap);
      memcpy(t->app_resid,p+cap,n-cap);
      t->app_len=n-cap; t->app_off=0;
      return (int)cap;
    }
    if(type==21) return 0;      /* alert (incl. encrypted close_notify) => EOF */
    /* ignore CCS / late handshake records (tickets, HelloRequest) */
  }
}
static void tls_close(tls_t*t){
  tls_send_record(t,21,(const u8*)"\x01\x00",2);  /* close_notify */
}

/* ------------------------------------------------------------- HTTP */
static int ci_prefix(const char*s,const char*pre){
  while(*pre){
    char a=*s,b=*pre;
    if(a>='A'&&a<='Z')a+=32; if(b>='A'&&b<='Z')b+=32;
    if(a!=b) return 0;
    s++; pre++;
  }
  return 1;
}
static int ci_find(const char*hay,const char*needle){
  size_t nl=strlen(needle);
  for(const char*p=hay;*p;p++){
    size_t i=0;
    while(i<nl){
      char a=p[i],b=needle[i];
      if(a>='A'&&a<='Z')a+=32; if(b>='A'&&b<='Z')b+=32;
      if(a!=b) break;
      i++;
    }
    if(i==nl) return 1;
  }
  return 0;
}

typedef struct { tls_t*t; u8 buf[16384]; size_t len,off; int eof; } rd_t;

static int rd_fill(rd_t*r){
  if(r->eof) return 0;
  if(r->off){ memmove(r->buf,r->buf+r->off,r->len-r->off); r->len-=r->off; r->off=0; }
  if(r->len>=sizeof r->buf) return 1;
  int n=tls_read(r->t,r->buf+r->len,sizeof r->buf-r->len);
  if(n<=0){ r->eof=1; return 0; }
  r->len+=(size_t)n;
  return 1;
}
static int rd_get(rd_t*r,u8*out,size_t n){
  size_t got=0;
  while(got<n){
    if(r->off>=r->len && !rd_fill(r)) return -1;
    size_t k=n-got; if(k>r->len-r->off) k=r->len-r->off;
    memcpy(out+got,r->buf+r->off,k);
    r->off+=k; got+=k;
  }
  return 0;
}
static int rd_line(rd_t*r,char*out,size_t cap){
  size_t n=0;
  for(;;){
    u8 b;
    if(rd_get(r,&b,1)<0) return -1;
    if(b=='\n') break;
    if(b!='\r' && n+1<cap) out[n++]=(char)b;
  }
  out[n]=0;
  return 0;
}
static void stream_chunked(rd_t*r,FILE*out){
  for(;;){
    char line[64];
    if(rd_line(r,line,sizeof line)) die("EOF in chunked stream");
    long sz=strtol(line,NULL,16);
    if(sz<0) die("bad chunk size");
    if(sz==0){                                    /* trailers until blank line */
      for(;;){ if(rd_line(r,line,sizeof line)) break; if(!line[0]) break; }
      return;
    }
    u8 tmp[8192]; long long rem=sz;
    while(rem>0){
      size_t k=rem>(long long)sizeof tmp?sizeof tmp:(size_t)rem;
      if(rd_get(r,tmp,k)) die("EOF in chunk data");
      fwrite(tmp,1,k,out);
      rem-=(long long)k;
    }
    u8 b;
    if(rd_get(r,&b,1)<0||b!='\r') die("bad chunk terminator");
    if(rd_get(r,&b,1)<0||b!='\n') die("bad chunk terminator");
  }
}
static void stream_fixed(rd_t*r,FILE*out,long long len){
  u8 tmp[8192];
  while(len>0){
    size_t k=len>(long long)sizeof tmp?sizeof tmp:(size_t)len;
    if(rd_get(r,tmp,k)) die("connection ended before Content-Length satisfied");
    fwrite(tmp,1,k,out);
    len-=(long long)k;
  }
}
static void stream_till_close(rd_t*r,FILE*out){
  if(r->len>r->off){ fwrite(r->buf+r->off,1,r->len-r->off,out); r->off=r->len; }
  u8 tmp[8192];
  for(;;){
    int n=tls_read(r->t,tmp,sizeof tmp);
    if(n<0) die("read error");
    if(n==0) return;
    fwrite(tmp,1,(size_t)n,out);
  }
}

typedef struct { int status; char location[2048]; } http_meta;

static void http_exchange(tls_t*t,const char*host,int port,const char*path,
                          FILE*out,http_meta*m){
  char hb[300];
  if(port!=443) snprintf(hb,sizeof hb,"%s:%d",host,port);
  else snprintf(hb,sizeof hb,"%s",host);
  char req[4096];
  int rl=snprintf(req,sizeof req,
      "GET %s HTTP/1.1\r\n"
      "Host: %s\r\n"
      "User-Agent: tls12demo/1.0\r\n"
      "Accept: */*\r\n"
      "Connection: close\r\n\r\n",
      path,hb);
  if(rl<0||(size_t)rl>=sizeof req) die("request too long");
  if(tls_write(t,req,(size_t)rl)) die("send failed");

  rd_t r; memset(&r,0,sizeof r); r.t=t;
  char line[8192];
  if(rd_line(&r,line,sizeof line)) die("no HTTP response (server closed early)");
  if(strncmp(line,"HTTP/1.",7)) die("bad status line: %.80s",line);
  m->status=atoi(line+9);
  m->location[0]=0;
  long long clen=-1; int chunked=0;
  for(;;){
    if(rd_line(&r,line,sizeof line)) die("EOF in headers");
    if(!line[0]) break;
    if(ci_prefix(line,"Content-Length:")) clen=atoll(line+15);
    else if(ci_prefix(line,"Transfer-Encoding:")&&ci_find(line+18,"chunked")) chunked=1;
    else if(ci_prefix(line,"Location:")){
      const char*v=line+9; while(*v==' '||*v=='\t') v++;
      snprintf(m->location,sizeof m->location,"%s",v);
    }
  }
  mtls_log("HTTP %d%s",m->status,chunked?" (chunked)":(clen>=0?"":" (read until close)"));
  if((m->status>=300&&m->status<400)||m->status==204||m->status==304) return;
  if(chunked) stream_chunked(&r,out);
  else if(clen>=0) stream_fixed(&r,out,clen);
  else stream_till_close(&r,out);
}

/* ------------------------------------------------------------- URL / connect / fetch */
typedef struct { char host[256]; int port; char path[2048]; } url_t;

static void parse_url(const char*u,url_t*o){
  if(strncmp(u,"https://",8)==0) u+=8;
  else if(strncmp(u,"http://",7)==0) die("plain http not supported; use https://");
  const char*slash=strchr(u,'/');
  size_t hl=slash?(size_t)(slash-u):strlen(u);
  const char*colon=(const char*)memchr(u,':',hl);
  if(colon){
    size_t cl=hl-(size_t)(colon-u);
    if((size_t)(colon-u)+1>sizeof o->host) die("host too long");
    memcpy(o->host,u,(size_t)(colon-u)); o->host[colon-u]=0;
    o->port=atoi(colon+1);
    if(o->port<=0||o->port>65535) die("bad port");
    (void)cl;
  } else {
    if(hl+1>sizeof o->host) die("host too long");
    memcpy(o->host,u,hl); o->host[hl]=0;
    o->port=443;
  }
  if(slash) snprintf(o->path,sizeof o->path,"%s",slash);
  else snprintf(o->path,sizeof o->path,"/");
}

static int tcp_connect(const char*host,int port,int timeout_s){
  char ps[16]; snprintf(ps,sizeof ps,"%d",port);
  struct addrinfo hints; memset(&hints,0,sizeof hints);
  hints.ai_family=AF_UNSPEC; hints.ai_socktype=SOCK_STREAM;
  struct addrinfo*res=NULL;
  int rc=getaddrinfo(host,ps,&hints,&res);
  if(rc) die("getaddrinfo(%s): %s",host,gai_strerror(rc));
  int fd=-1;
  for(struct addrinfo*a=res;a;a=a->ai_next){
    fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);
    if(fd<0) continue;
    struct timeval tv; tv.tv_sec=timeout_s; tv.tv_usec=0;
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
    if(connect(fd,a->ai_addr,a->ai_addrlen)==0) break;
    close(fd); fd=-1;
  }
  freeaddrinfo(res);
  if(fd<0) die("cannot connect to %s:%d (%s)",host,port,strerror(errno));
  mtls_log("TCP connected to %s:%d",host,port);
  return fd;
}



/* ================================================================== public API */
struct mtls_conn { tls_t t; int broken; char err[256]; };

static int mtls_inited = 0;
static void mtls_global_init(void){ if(!mtls_inited){ aes_init_sbox(); curves_init(); mtls_inited=1; } }
static void mtls_seterr(char*err,size_t errlen,const char*msg){ if(err&&errlen){ snprintf(err,errlen,"%s",msg); } }

void mtls_set_log(FILE *f){ mtls_logfp=f; }

int mtls_init(const char *ca_bundle, char *err, size_t errlen){
  mtls_global_init();
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; mtls_seterr(err,errlen,j.msg); return -1; }
  const char*path=ca_bundle;
  if(!path){
    for(int i=0;ca_candidates[i];i++) if(access(ca_candidates[i],R_OK)==0){ path=ca_candidates[i]; break; }
    if(!path) die("no system CA bundle found; pass a bundle file to mtls_init");
  }
  load_ca_file(path);
  mtls_cur=prev;
  return NTRUST;
}

static void mtls_free_conn(mtls_conn*c){
  if(!c) return;
  if(c->t.fd>0) close(c->t.fd);
  while(c->t.nowned) t_free(&c->t,c->t.owned[c->t.nowned-1]);
  free(c->t.hs.p); free(c->t.rx.p);
  free(c);
}

mtls_conn *mtls_connect(const char *host, int port, const mtls_opts *opts, char *err, size_t errlen){
  mtls_global_init();
  mtls_conn *c=(mtls_conn*)calloc(1,sizeof *c);
  if(!c){ mtls_seterr(err,errlen,"out of memory"); return NULL; }
  c->t.fd=-1;
  if(!host||!*host||strlen(host)>=sizeof c->t.hostbuf){ mtls_seterr(err,errlen,"bad host name"); free(c); return NULL; }
  snprintf(c->t.hostbuf,sizeof c->t.hostbuf,"%s",host);
  c->t.host=c->t.hostbuf;
  c->t.insecure=opts?opts->insecure:0;
  if(!c->t.insecure && !NTRUST){ mtls_seterr(err,errlen,"no trusted roots loaded: call mtls_init() first (or set insecure)"); free(c); return NULL; }
  int timeout=(opts&&opts->timeout_s>0)?opts->timeout_s:20;
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; mtls_seterr(err,errlen,j.msg); mtls_free_conn(c); return NULL; }
  buf_init(&c->t.hs,16384); buf_init(&c->t.rx,16384);
  c->t.fd=tcp_connect(host,port,timeout);
  tls_handshake(&c->t);
  mtls_cur=prev;
  return c;
}

long mtls_write(mtls_conn *c, const void *data, size_t len){
  if(!c||c->broken) return -1;
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; c->broken=1; snprintf(c->err,sizeof c->err,"%s",j.msg); return -1; }
  const u8*p=(const u8*)data; size_t done=0;
  while(done<len){                                   /* records carry at most 16 KB of plaintext */
    size_t n=len-done; if(n>16384) n=16384;
    if(tls_write(&c->t,p+done,n)){ mtls_cur=prev; c->broken=1; snprintf(c->err,sizeof c->err,"send failed (%s)",strerror(errno)); return -1; }
    done+=n;
  }
  mtls_cur=prev;
  return (long)len;
}

long mtls_read(mtls_conn *c, void *buf, size_t cap){
  if(!c||c->broken) return -1;
  if(!cap) return 0;
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; c->broken=1; snprintf(c->err,sizeof c->err,"%s",j.msg); return -1; }
  int n=tls_read(&c->t,(u8*)buf,cap);
  mtls_cur=prev;
  if(n<0){ c->broken=1; snprintf(c->err,sizeof c->err,"connection lost"); return -1; }
  return n;
}

const char *mtls_error(const mtls_conn *c){ return c?c->err:"no connection"; }
const char *mtls_cipher(const mtls_conn *c){ return (c&&c->t.suite)?c->t.suite->name:""; }

void mtls_close(mtls_conn *c){
  if(!c) return;
  if(!c->broken){
    mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
    if(!setjmp(j.jb)) tls_close(&c->t);              /* best effort close_notify */
    mtls_cur=prev;
  }
  mtls_free_conn(c);
}

/* each step that can die() gets its own setjmp frame, so the redirect loop below has none */
static int mtls_parse_url_safe(const char*urlstr,url_t*u,char*err,size_t errlen){
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; mtls_seterr(err,errlen,j.msg); return -1; }
  parse_url(urlstr,u);
  mtls_cur=prev; return 0;
}
static int mtls_http_safe(mtls_conn*c,const url_t*u,FILE*out,http_meta*m,char*err,size_t errlen){
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; mtls_seterr(err,errlen,j.msg); c->broken=1; return -1; }
  http_exchange(&c->t,u->host,u->port,u->path,out,m);
  mtls_cur=prev; return 0;
}
int mtls_https_get(const char *url, FILE *out, const mtls_opts *opts, char *err, size_t errlen){
  char next[4096]; const char*urlstr=url; int status=-1;
  for(int hop=0;;hop++){
    if(hop>6){ mtls_seterr(err,errlen,"too many redirects"); return -1; }
    url_t u;
    if(mtls_parse_url_safe(urlstr,&u,err,errlen)) return -1;
    mtls_conn *c=mtls_connect(u.host,u.port,opts,err,errlen);
    if(!c) return -1;
    http_meta m; memset(&m,0,sizeof m);
    if(mtls_http_safe(c,&u,out,&m,err,errlen)){ mtls_close(c); return -1; }
    mtls_close(c);
    status=m.status;
    if(m.status>=300&&m.status<400&&m.location[0]){
      if(strncmp(m.location,"https://",8)==0) snprintf(next,sizeof next,"%s",m.location);
      else if(m.location[0]=='/'){
        if(u.port!=443) snprintf(next,sizeof next,"https://%s:%d%s",u.host,u.port,m.location);
        else snprintf(next,sizeof next,"https://%s%s",u.host,m.location);
      } else {
        char base[2048]; snprintf(base,sizeof base,"%s",u.path);
        char*sl=strrchr(base,'/'); if(sl) sl[1]=0; else snprintf(base,sizeof base,"/");
        if(u.port!=443) snprintf(next,sizeof next,"https://%s:%d%s%s",u.host,u.port,base,m.location);
        else snprintf(next,sizeof next,"https://%s%s%s",u.host,base,m.location);
      }
      urlstr=next; continue;
    }
    return status;
  }
}

/* ================================================================== server side */
#include <netinet/in.h>
struct mtls_server {
  u8 *chain[MAX_CHAIN]; size_t chain_len[MAX_CHAIN]; int nchain;
  int curve;                    /* CURVE_P256 / CURVE_P384 of the certificate key */
  bn_t d;                       /* private key */
};

/* read a whole file */
static char *mtls_read_file(const char *path, size_t *len){
  FILE *f=fopen(path,"rb"); if(!f) die("cannot open %s: %s",path,strerror(errno));
  fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
  if(sz<0||sz>1<<20){ fclose(f); die("%s: bad size",path); }
  char *b=(char*)malloc((size_t)sz+1); if(!b){ fclose(f); die("oom"); }
  if(fread(b,1,(size_t)sz,f)!=(size_t)sz){ fclose(f); free(b); die("short read on %s",path); }
  fclose(f); b[sz]=0; if(len) *len=(size_t)sz; return b;
}
/* next PEM block "-----BEGIN <label>-----" after *pos; returns malloc'd DER or NULL */
static u8 *mtls_pem_next(const char *text, const char **pos, const char *label, size_t *dl){
  (void)text; char beg[80], end[80];
  snprintf(beg,sizeof beg,"-----BEGIN %s-----",label); snprintf(end,sizeof end,"-----END %s-----",label);
  const char *s=strstr(*pos,beg); if(!s) return NULL;
  s+=strlen(beg);
  const char *e=strstr(s,end); if(!e) return NULL;
  u8 *der=(u8*)malloc((size_t)(e-s)+4); if(!der) die("oom");
  *dl=b64_decode(s,(size_t)(e-s),der);
  *pos=e+strlen(end);
  return der;
}

/* ECDSA private key: SEC1 ECPrivateKey  SEQUENCE { INTEGER 1, OCTET STRING d, [0] curve OID ?, [1] pubkey ? } */
static int mtls_parse_sec1(mtls_server *s, const u8 *der, size_t dl, int curve_hint){
  cur_t c={der,dl,0}; u8 tag; const u8 *b; size_t bl;
  if(der_tlv(&c,&tag,&b,&bl)||tag!=0x30) return -1;
  cur_t q={b,bl,0};
  if(der_tlv(&q,&tag,&b,&bl)||tag!=0x02||bl!=1||b[0]!=1) return -1;
  const u8 *kd; size_t kl;
  if(der_tlv(&q,&tag,&kd,&kl)||tag!=0x04) return -1;
  int curve=curve_hint;
  while(q.n){
    if(der_tlv(&q,&tag,&b,&bl)) break;
    if(tag==0xA0){ cur_t o={b,bl,0}; const u8 *ob; size_t ol;
      if(!der_tlv(&o,&tag,&ob,&ol)&&tag==0x06){
        if(oid_eq(ob,ol,OID_P256,sizeof OID_P256)) curve=CURVE_P256;
        else if(oid_eq(ob,ol,OID_P384,sizeof OID_P384)) curve=CURVE_P384;
        else return -2; } }
  }
  if(!curve) return -2;
  s->curve=curve;
  bn_from_be(&s->d,kd,kl);
  return 0;
}
/* PKCS#8 PrivateKeyInfo  SEQUENCE { INTEGER 0, SEQUENCE { OID ecPublicKey, OID curve }, OCTET STRING { SEC1 } } */
static int mtls_parse_pkcs8(mtls_server *s, const u8 *der, size_t dl){
  cur_t c={der,dl,0}; u8 tag; const u8 *b; size_t bl;
  if(der_tlv(&c,&tag,&b,&bl)||tag!=0x30) return -1;
  cur_t q={b,bl,0};
  if(der_tlv(&q,&tag,&b,&bl)||tag!=0x02) return -1;
  if(der_tlv(&q,&tag,&b,&bl)||tag!=0x30) return -1;
  cur_t a={b,bl,0}; const u8 *ob; size_t ol;
  if(der_tlv(&a,&tag,&ob,&ol)||tag!=0x06) return -1;
  if(!oid_eq(ob,ol,OID_EC_PUB,sizeof OID_EC_PUB)) return -3;          /* not an EC key (RSA?) */
  int curve=0;
  if(!der_tlv(&a,&tag,&ob,&ol)&&tag==0x06){
    if(oid_eq(ob,ol,OID_P256,sizeof OID_P256)) curve=CURVE_P256;
    else if(oid_eq(ob,ol,OID_P384,sizeof OID_P384)) curve=CURVE_P384;
    else return -2;
  }
  if(der_tlv(&q,&tag,&b,&bl)||tag!=0x04) return -1;
  return mtls_parse_sec1(s,b,bl,curve);
}

/* RFC 6979 deterministic-nonce ECDSA, hash h = SHA-256 for P-256 / SHA-384 for P-384; DER signature out */
static size_t mtls_ecdsa_sign(int curve, const bn_t *d, const hash_t *h, const u8 *digest, u8 *out){
  const curve_t *c=curve_by_id(curve);
  size_t ql=c->flen, hl=h->hlen;
  bn_t z; bn_from_be(&z,digest,hl);
  int nbits=bn_bits(&c->n); if((int)(hl*8)>nbits) bn_shr(&z,(int)(hl*8)-nbits);
  bn_t zr=z; if(bn_cmp(&zr,&c->n)>=0) bn_sub(&zr,&c->n);
  u8 x[48], zb[48]; bn_to_be(d,x,ql); bn_to_be(&zr,zb,ql);
  u8 V[64], K[64], buf[64+1+48+48];
  memset(V,1,hl); memset(K,0,hl);
  size_t n=0; memcpy(buf,V,hl); n=hl; buf[n++]=0; memcpy(buf+n,x,ql); n+=ql; memcpy(buf+n,zb,ql); n+=ql;
  hmac_calc(h,K,hl,buf,n,(const u8*)"",0,K); hmac_calc(h,K,hl,V,hl,(const u8*)"",0,V);
  memcpy(buf,V,hl); buf[hl]=1;
  hmac_calc(h,K,hl,buf,n,(const u8*)"",0,K); hmac_calc(h,K,hl,V,hl,(const u8*)"",0,V);
  mont_ctx cn; mont_init(&cn,&c->n);
  mont_ctx cp; mont_init(&cp,&c->p);
  for(;;){
    u8 T[96]; size_t tl=0;
    while(tl<ql){ hmac_calc(h,K,hl,V,hl,(const u8*)"",0,V); size_t cpy=(ql-tl<hl)?ql-tl:hl; memcpy(T+tl,V,cpy); tl+=cpy; }
    bn_t k; bn_from_be(&k,T,ql);
    if((int)(ql*8)>nbits) bn_shr(&k,(int)(ql*8)-nbits);
    if(!bn_is_zero(&k)&&bn_cmp(&k,&c->n)<0){
      ec_pt G={c->gx,c->gy,0},R; ec_mul(&cp,&c->p,&R,&G,&k);
      bn_t r=R.x; if(bn_cmp(&r,&c->n)>=0) bn_sub(&r,&c->n);
      if(!R.inf&&!bn_is_zero(&r)){
        bn_t kinv,rd,sum,sg;
        bn_modinv(&kinv,&k,&c->n);
        bn_modmul_c(&cn,&r,d,&rd);
        bn_modadd(&sum,&zr,&rd,&c->n);
        bn_modmul_c(&cn,&kinv,&sum,&sg);
        bn_norm(&sg);
        if(!bn_is_zero(&sg)){
          u8 rb[49], sb[49]; rb[0]=0; sb[0]=0;
          bn_to_be(&r,rb+1,ql); bn_to_be(&sg,sb+1,ql);
          const u8 *rp=rb+1; size_t rl=ql; while(rl>1&&rp[0]==0){ rp++; rl--; } if(rp[0]&0x80){ rp--; rl++; }
          const u8 *sp=sb+1; size_t sl=ql; while(sl>1&&sp[0]==0){ sp++; sl--; } if(sp[0]&0x80){ sp--; sl++; }
          size_t body=2+rl+2+sl, o=0;
          out[o++]=0x30; if(body>=128) out[o++]=0x81; out[o++]=(u8)body;
          out[o++]=0x02; out[o++]=(u8)rl; memcpy(out+o,rp,rl); o+=rl;
          out[o++]=0x02; out[o++]=(u8)sl; memcpy(out+o,sp,sl); o+=sl;
          return o;
        }
      }
    }
    memcpy(buf,V,hl); buf[hl]=0;
    hmac_calc(h,K,hl,buf,hl+1,(const u8*)"",0,K); hmac_calc(h,K,hl,V,hl,(const u8*)"",0,V);
  }
}

static void mtls_server_free_parts(mtls_server *s){
  if(!s) return;
  for(int i=0;i<s->nchain;i++) free(s->chain[i]);
  memset(&s->d,0,sizeof s->d);
  free(s);
}
void mtls_server_free(mtls_server *s){ mtls_server_free_parts(s); }

mtls_server *mtls_server_new(const char *cert_pem_file, const char *key_pem_file, char *err, size_t errlen){
  mtls_global_init();
  mtls_server *s=(mtls_server*)calloc(1,sizeof *s);
  if(!s){ mtls_seterr(err,errlen,"out of memory"); return NULL; }
  /* volatile: these are set after setjmp() and must still be right after a longjmp() back to it */
  char *volatile ctext=NULL, *volatile ktext=NULL; u8 *volatile kder=NULL;
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){ mtls_cur=prev; mtls_seterr(err,errlen,j.msg); free(ctext); free(ktext); free(kder); mtls_server_free_parts(s); return NULL; }
  ctext=mtls_read_file(cert_pem_file,NULL);
  const char *pos=ctext; size_t dl;
  u8 *der;
  while(s->nchain<MAX_CHAIN && (der=mtls_pem_next(ctext,&pos,"CERTIFICATE",&dl))){ s->chain[s->nchain]=der; s->chain_len[s->nchain]=dl; s->nchain++; }
  if(!s->nchain) die("no CERTIFICATE in %s",cert_pem_file);
  x509_t leaf;
  if(x509_parse(&leaf,s->chain[0],s->chain_len[0])) die("%s: the first certificate could not be parsed",cert_pem_file);
  if(leaf.pk_type!=PK_EC) die("%s: the server certificate must have an ECDSA (P-256 or P-384) key",cert_pem_file);
  ktext=mtls_read_file(key_pem_file,NULL);
  if(strstr(ktext,"ENCRYPTED")) die("%s: encrypted private keys are not supported (export it without a passphrase)",key_pem_file);
  if(strstr(ktext,"RSA PRIVATE KEY")) die("%s: RSA keys are not supported by this server (use an ECDSA P-256 key)",key_pem_file);
  int rc;
  pos=ktext;
  if((kder=mtls_pem_next(ktext,&pos,"EC PRIVATE KEY",&dl))) rc=mtls_parse_sec1(s,kder,dl,0);
  else { pos=ktext; if(!(kder=mtls_pem_next(ktext,&pos,"PRIVATE KEY",&dl))) die("%s: no PRIVATE KEY block",key_pem_file);
         rc=mtls_parse_pkcs8(s,kder,dl); }
  memset(kder,0,dl); free(kder); kder=NULL;
  if(rc==-3) die("%s: not an EC key (RSA keys are not supported; use ECDSA P-256)",key_pem_file);
  if(rc==-2) die("%s: unsupported curve (use P-256 or P-384)",key_pem_file);
  if(rc) die("%s: the private key could not be parsed",key_pem_file);
  if(s->curve!=leaf.ec_curve) die("the key's curve does not match the certificate's");
  { /* the key must belong to the certificate: d*G == certificate public key */
    const curve_t *c=curve_by_id(s->curve);
    if(bn_is_zero(&s->d)||bn_cmp(&s->d,&c->n)>=0) die("%s: invalid private key value",key_pem_file);
    mont_ctx cp; mont_init(&cp,&c->p); ec_pt G={c->gx,c->gy,0},Q; ec_mul(&cp,&c->p,&Q,&G,&s->d);
    if(Q.inf||bn_cmp(&Q.x,&leaf.ec_x)||bn_cmp(&Q.y,&leaf.ec_y)) die("the private key does not belong to the certificate in %s",cert_pem_file);
  }
  memset(ktext,0,strlen(ktext)); free(ktext); free(ctext);
  mtls_cur=prev;
  mtls_log("server: %d certificate(s), %s key",s->nchain,s->curve==CURVE_P256?"P-256":"P-384");
  return s;
}

/* the server half of the TLS 1.2 handshake */
static void tls_server_handshake(tls_t *t, const mtls_server *s){
  u8 mt,*body; size_t bl;
  /* ---- ClientHello ---- */
  if(tls_get_hs(t,&mt,&body,&bl)) die("client closed the connection before its ClientHello");
  if(mt!=1) die("expected ClientHello, got handshake type %d",mt);
  int want_suite[2]; want_suite[0]= s->curve==CURVE_P384?0xC02C:0xC02B; want_suite[1]= s->curve==CURVE_P384?0xC02B:0xC02C;
  u16 want_sig = s->curve==CURVE_P384?0x0503:0x0403;          /* ecdsa_secp384r1_sha384 / ecdsa_secp256r1_sha256 */
  int g_x25519=0,g_p256=0,g_p384=0,have_groups=0,have_sigalgs=0,sig_ok=0,reneg=0,pointfmt=0,ems=0;
  int cs_ok[2]={0,0};
  {
    cur_t c={body,bl,0};
    u16 ver=c_u16(&c);
    if(c.err||ver<0x0303) die("client offers only TLS %04x (this server needs TLS 1.2)",ver);
    const u8 *cr=c_ptr(&c,32); if(!cr) die("short ClientHello");
    memcpy(t->cr,cr,32);
    u8 sidl=c_u8(&c); if(sidl>32||!c_ptr(&c,sidl)) die("bad ClientHello session id");
    u16 csl=c_u16(&c); const u8 *cs=c_ptr(&c,csl); if(!cs||(csl&1)) die("bad ClientHello cipher list");
    for(u16 i=0;i+1<csl;i+=2){ u16 id=(u16)((cs[i]<<8)|cs[i+1]);
      if(id==want_suite[0]) cs_ok[0]=1; if(id==want_suite[1]) cs_ok[1]=1; if(id==0x00FF) reneg=1; }
    u8 cml=c_u8(&c); if(!c_ptr(&c,cml)) die("bad ClientHello compression list");
    if(c.n>=2){
      u16 el=c_u16(&c); const u8 *eb=c_ptr(&c,el); if(!eb) die("bad ClientHello extensions");
      cur_t e={eb,el,0};
      while(e.n>=4){
        u16 et=c_u16(&e), elen=c_u16(&e); const u8 *ed=c_ptr(&e,elen); if(!ed) die("bad ClientHello extension");
        cur_t x={ed,elen,0};
        if(et==0x000A){ have_groups=1; u16 l=c_u16(&x); for(u16 i=0;i+1<l&&x.n>=2;i+=2){ u16 g=c_u16(&x); if(g==0x1D)g_x25519=1; else if(g==0x17)g_p256=1; else if(g==0x18)g_p384=1; } }
        else if(et==0x000D){ have_sigalgs=1; u16 l=c_u16(&x); for(u16 i=0;i+1<l&&x.n>=2;i+=2){ if(c_u16(&x)==want_sig) sig_ok=1; } }
        else if(et==0xFF01) reneg=1;
        else if(et==0x000B) pointfmt=1;
        else if(et==0x0017) ems=1;
      }
    }
  }
  t_free(t,body);
  (void)ems;   /* extended master secret is not implemented: we simply do not confirm it */
  t->suite=NULL;
  for(int k=0;k<2&&!t->suite;k++) if(cs_ok[k]) for(int i=0;i<NSUITES;i++) if(SUITES[i].id==want_suite[k]){ t->suite=&SUITES[i]; break; }
  if(!t->suite) die("the client offers none of our cipher suites (ECDHE-ECDSA with AES-GCM)");
  if(have_sigalgs&&!sig_ok) die("the client does not accept %s signatures",s->curve==CURVE_P384?"ECDSA P-384/SHA-384":"ECDSA P-256/SHA-256");
  if(have_groups && !(s->curve==CURVE_P384?g_p384:g_p256))
    die("the client does not accept %s keys (it is not in its supported groups)",s->curve==CURVE_P384?"P-384":"P-256");
  if(g_x25519) t->curve=0x001D; else if(g_p256||!have_groups) t->curve=0x0017; else if(g_p384) t->curve=0x0018;
  else die("the client offers none of our key-exchange groups (X25519, P-256, P-384)");
  mtls_log("server: ClientHello ok -> %s, group %04x",t->suite->name,t->curve);

  /* ---- ServerHello ---- */
  rnd_bytes(t->sr,32);
  { u8 sh[96]; size_t n=0;
    put_be16(sh+n,0x0303); n+=2; memcpy(sh+n,t->sr,32); n+=32; sh[n++]=0;      /* no session id: no resumption */
    put_be16(sh+n,t->suite->id); n+=2; sh[n++]=0;
    size_t extpos=n; n+=2;
    if(reneg){ put_be16(sh+n,0xFF01); n+=2; put_be16(sh+n,1); n+=2; sh[n++]=0; }  /* secure renegotiation: none yet */
    if(pointfmt){ put_be16(sh+n,0x000B); n+=2; put_be16(sh+n,2); n+=2; sh[n++]=1; sh[n++]=0; }
    put_be16(sh+extpos,(u16)(n-extpos-2));
    tls_send_hs(t,2,sh,n); }
  /* ---- Certificate ---- */
  { size_t tot=0; for(int i=0;i<s->nchain;i++) tot+=3+s->chain_len[i];
    u8 *cm=(u8*)t_own(t,xmalloc(3+tot)); size_t o=0;
    put_be24(cm,(u32)tot); o=3;
    for(int i=0;i<s->nchain;i++){ put_be24(cm+o,(u32)s->chain_len[i]); o+=3; memcpy(cm+o,s->chain[i],s->chain_len[i]); o+=s->chain_len[i]; }
    tls_send_hs(t,11,cm,o); t_free(t,cm); }
  /* ---- ServerKeyExchange: our ephemeral key, signed with the certificate key ---- */
  u8 priv[48],pub[256]; size_t publen;
  ecdhe_keypair(t,priv,pub,&publen);
  { u8 params[4+256]; size_t pl=0;
    params[pl++]=3; put_be16(params+pl,(u16)t->curve); pl+=2; params[pl++]=(u8)publen; memcpy(params+pl,pub,publen); pl+=publen;
    u8 sm[64+4+256]; memcpy(sm,t->cr,32); memcpy(sm+32,t->sr,32); memcpy(sm+64,params,pl);
    const hash_t *h = s->curve==CURVE_P384?&H384:&H256;
    u8 dg[64]; hash_once(h,sm,64+pl,dg);
    u8 sig[160]; size_t sl=mtls_ecdsa_sign(s->curve,&s->d,h,dg,sig);
    u8 ske[4+256+4+160]; size_t n=0; memcpy(ske,params,pl); n=pl;
    ske[n++]=(u8)(want_sig>>8); ske[n++]=(u8)want_sig; put_be16(ske+n,(u16)sl); n+=2; memcpy(ske+n,sig,sl); n+=sl;
    tls_send_hs(t,12,ske,n); }
  tls_send_hs(t,14,(const u8*)"",0);                          /* ServerHelloDone */

  /* ---- ClientKeyExchange ---- */
  if(tls_get_hs(t,&mt,&body,&bl)) die("client closed the connection during the handshake");
  if(mt==11) die("the client sent a certificate, but none was requested");
  if(mt!=16) die("expected ClientKeyExchange, got handshake type %d",mt);
  u8 pms[64]; size_t pmslen;
  { cur_t k={body,bl,0}; u8 l=c_u8(&k); const u8 *cpub=c_ptr(&k,l);
    if(!cpub||k.n) die("bad ClientKeyExchange");
    pmslen=ecdhe_shared(t,priv,cpub,l,pms); }
  t_free(t,body);
  /* ---- key schedule (same as the client), then swap: the server sends with the server key ---- */
  { u8 seed[64],kseed[64],kblock[2*32+8];
    memcpy(seed,t->cr,32); memcpy(seed+32,t->sr,32);
    prf(t->suite->prf,pms,pmslen,"master secret",seed,64,t->master,48);
    memcpy(kseed,t->sr,32); memcpy(kseed+32,t->cr,32);
    prf(t->suite->prf,t->master,48,"key expansion",kseed,64,kblock,2*t->suite->keylen+8);
    /* the record code sends with the "c" key and receives with the "s" key: give it the server's view */
    memcpy(t->swk,kblock,t->suite->keylen);                          /* client write key: we RECEIVE with it */
    memcpy(t->cwk,kblock+t->suite->keylen,t->suite->keylen);         /* server write key: we SEND with it */
    memcpy(t->siv,kblock+2*t->suite->keylen,4);
    memcpy(t->civ,kblock+2*t->suite->keylen+4,4);
    memset(pms,0,sizeof pms); memset(priv,0,sizeof priv); memset(kblock,0,sizeof kblock);
    aes_setkey(&t->ca,t->cwk,8*t->suite->keylen);
    aes_setkey(&t->sa,t->swk,8*t->suite->keylen);
    u8 z16[16]; memset(z16,0,16); aes_enc(&t->ca,z16,t->cH); aes_enc(&t->sa,z16,t->sH); }
  /* ---- client ChangeCipherSpec + Finished ---- */
  if(tls_get_hs(t,&mt,&body,&bl)) die("client closed the connection before its Finished");
  if(mt!=20||bl!=12) die("expected the client's Finished, got handshake type %d",mt);
  if(!t->senc) die("client Finished arrived without ChangeCipherSpec");
  { u8 th[64],vh[12];
    hash_once(t->suite->prf,t->hs.p,t->hs.len-(4+bl),th);
    prf(t->suite->prf,t->master,48,"client finished",th,t->suite->prf->hlen,vh,12);
    if(memcmp(body,vh,12)) die("client Finished verify FAILED"); }
  t_free(t,body);
  /* ---- our ChangeCipherSpec + Finished ---- */
  tls_send_record(t,20,(const u8*)"\x01",1);
  t->cenc=1;
  { u8 th[64],vh[12];
    hash_once(t->suite->prf,t->hs.p,t->hs.len,th);
    prf(t->suite->prf,t->master,48,"server finished",th,t->suite->prf->hlen,vh,12);
    tls_send_hs(t,20,vh,12); }
  mtls_log("server: handshake complete (%s)",t->suite->name);
}

int mtls_listen(int port, char *err, size_t errlen){
  int fd=socket(AF_INET6,SOCK_STREAM,0), one=1, zero=0;
  if(fd>=0){
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&zero,sizeof zero);
    struct sockaddr_in6 a; memset(&a,0,sizeof a); a.sin6_family=AF_INET6; a.sin6_port=htons((u16)port); a.sin6_addr=in6addr_any;
    if(bind(fd,(struct sockaddr*)&a,sizeof a)==0 && listen(fd,64)==0) return fd;
    close(fd);
  }
  fd=socket(AF_INET,SOCK_STREAM,0);
  if(fd<0){ mtls_seterr(err,errlen,strerror(errno)); return -1; }
  setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a4; memset(&a4,0,sizeof a4); a4.sin_family=AF_INET; a4.sin_port=htons((u16)port); a4.sin_addr.s_addr=htonl(INADDR_ANY);
  if(bind(fd,(struct sockaddr*)&a4,sizeof a4)||listen(fd,64)){
    char m[160]; snprintf(m,sizeof m,"cannot listen on port %d: %s",port,strerror(errno)); mtls_seterr(err,errlen,m); close(fd); return -1; }
  return fd;
}

mtls_conn *mtls_server_handshake(mtls_server *s, int fd, const mtls_opts *opts, char *err, size_t errlen){
  mtls_global_init();
  if(!s||fd<0){ mtls_seterr(err,errlen,"no server or socket"); if(fd>=0) close(fd); return NULL; }
  mtls_conn *c=(mtls_conn*)calloc(1,sizeof *c);
  if(!c){ mtls_seterr(err,errlen,"out of memory"); close(fd); return NULL; }
  c->t.fd=fd; c->t.host=c->t.hostbuf;
  int timeout=(opts&&opts->timeout_s>0)?opts->timeout_s:20;
  struct timeval tv; tv.tv_sec=timeout; tv.tv_usec=0;
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv); setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
  mtls_jmp_t j; mtls_jmp_t *prev=mtls_cur; mtls_cur=&j;
  if(setjmp(j.jb)){
    mtls_cur=prev; mtls_seterr(err,errlen,j.msg);
    { mtls_jmp_t j2; mtls_jmp_t *p2=mtls_cur; mtls_cur=&j2;           /* tell the client: fatal handshake_failure */
      if(!setjmp(j2.jb)) tls_send_record(&c->t,21,(const u8*)"\x02\x28",2);
      mtls_cur=p2; }
    mtls_free_conn(c); return NULL;
  }
  buf_init(&c->t.hs,16384); buf_init(&c->t.rx,16384);
  tls_server_handshake(&c->t,s);
  mtls_cur=prev;
  return c;
}

mtls_conn *mtls_accept(mtls_server *s, int listen_fd, const mtls_opts *opts, char *err, size_t errlen){
  int fd;
  do { fd=accept(listen_fd,NULL,NULL); } while(fd<0&&errno==EINTR);
  if(fd<0){ char m[120]; snprintf(m,sizeof m,"accept: %s",strerror(errno)); mtls_seterr(err,errlen,m); return NULL; }
  return mtls_server_handshake(s,fd,opts,err,errlen);
}
#endif /* MINITLS12_IMPLEMENTATION_DONE */
#endif /* MINITLS12_IMPLEMENTATION */
