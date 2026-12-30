/* test_sign.c - ECDSA signing (RFC 6979) check: reads "curve d_hex msg_hex" lines, prints the DER signature hex.
 * check_sign.py feeds it random keys/messages and compares with Python's cryptography (deterministic signing). */
#define MINITLS12_IMPLEMENTATION
#include "../minitls12.h"
static int hexval(int c){ return c<='9'?c-'0':(c|32)-'a'+10; }
static size_t unhex(const char *h, u8 *o){ size_t n=0; while(h[0]&&h[1]&&h[0]!=' '&&h[0]!='\n'){ o[n++]=(u8)(hexval(h[0])<<4|hexval(h[1])); h+=2; } return n; }
int main(void){
  mtls_global_init();                       /* same init calls the library makes before any crypto */
  static char line[70000]; static u8 msg[40000];
  while(fgets(line,sizeof line,stdin)){
    int curve=atoi(line); char *p=strchr(line,' '); if(!p) continue; p++;
    u8 db[64]; size_t dl=unhex(p,db); p=strchr(p,' '); if(!p) continue; p++;
    size_t ml=unhex(p,msg);
    const hash_t *h = curve==384?&H384:&H256;
    u8 dg[64]; hash_once(h,msg,ml,dg);
    bn_t d; bn_from_be(&d,db,dl);
    u8 sig[160]; size_t sl=mtls_ecdsa_sign(curve==384?CURVE_P384:CURVE_P256,&d,h,dg,sig);
    for(size_t i=0;i<sl;i++) printf("%02x",sig[i]); printf("\n");
  }
  return 0;
}
