// ============================================================================
//  minitls.cpp — a single-file, cross-platform, TLS-1.3-style secure channel
//  ---------------------------------------------------------------------------
//  What it is:
//    * Complete crypto implemented from scratch, dependency-free:
//        SHA-256, SHA-512, HMAC, HKDF, ChaCha20, Poly1305, ChaCha20-Poly1305,
//        X25519 (RFC 7748), Ed25519 (RFC 8032) with generic mod-L bignums.
//        Field arithmetic is portable 10-limb (no __int128) -> MSVC friendly.
//    * TLS 1.3-shaped protocol (custom wire format "Minitls 1.0"):
//        ClientHello/ServerHello (X25519 shares)
//        -> HKDF-SHA256 key schedule (handshake + master + traffic secrets)
//        -> encrypted Certificate + CertificateVerify + Finished
//        -> application data as AEAD records with inner content type,
//           per-record 64-bit sequence-number nonces, alerts, close_notify.
//    * Certificates: simple signed binary blobs (CA pins + server certs),
//      with generation helpers (like mbedtls's cert_write, but simpler).
//    * PSK-only mode (no certificates).
//    * Cross-platform TCP demo client/server + in-memory pipe transport.
//
//  What it is NOT (vs wolfSSL/mbedTLS):
//    * Not wire-compatible with RFC 8446 / OpenSSL; custom record/cert format.
//    * No X.509/ASN.1, no RSA/ECDSA/P-256, no 1.2 downgrade, no resumption /
//      0-RTT / key update / DTLS, no side-channel hardening, not audited.
//    * Educational / reference quality. DO NOT use to protect real secrets.
//
//  Build:
//    g++/clang : g++ -std=c++17 -O2 -o minitls minitls.cpp -lpthread
//    MSVC      : cl /std:c++17 /O2 /EHsc minitls.cpp
// ============================================================================

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <bcrypt.h>
#  pragma comment(lib, "ws2_32.lib")
#  pragma comment(lib, "bcrypt.lib")
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <arpa/inet.h>
#  include <netdb.h>
#  include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace minitls {

// ===========================================================================
//  Section 1 — small utilities
// ===========================================================================

static inline uint32_t load32_le(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static inline uint64_t load64_le(const uint8_t* p) {
  return (uint64_t)load32_le(p) | ((uint64_t)load32_le(p + 4) << 32);
}
static inline uint32_t load32_be(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t load64_be(const uint8_t* p) {
  return ((uint64_t)load32_be(p) << 32) | (uint64_t)load32_be(p + 4);
}
static inline void store32_le(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void store64_le(uint8_t* p, uint64_t v) {
  store32_le(p, (uint32_t)v); store32_le(p + 4, (uint32_t)(v >> 32));
}
static inline void store32_be(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void store64_be(uint8_t* p, uint64_t v) {
  store32_be(p, (uint32_t)(v >> 32)); store32_be(p + 4, (uint32_t)v);
}
static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static inline uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static std::string bin2hex(const uint8_t* d, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s; s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; }
  return s;
}
static std::vector<uint8_t> hex2bin(const char* s) {
  std::vector<uint8_t> out;
  size_t n = strlen(s);
  for (size_t i = 0; i + 1 < n; i += 2) {
    auto v = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return 0;
    };
    out.push_back((uint8_t)((v(s[i]) << 4) | v(s[i + 1])));
  }
  return out;
}

// byte-buffer writer / bounds-checked reader -------------------------------
struct Writer {
  std::vector<uint8_t> b;
  void u8(uint8_t x) { b.push_back(x); }
  void u16(uint16_t x) { b.push_back((uint8_t)(x >> 8)); b.push_back((uint8_t)x); }
  void u24(uint32_t x) { b.push_back((uint8_t)(x >> 16)); b.push_back((uint8_t)(x >> 8)); b.push_back((uint8_t)x); }
  void i64(int64_t v) { uint64_t x = (uint64_t)v; for (int i = 7; i >= 0; i--) b.push_back((uint8_t)(x >> (8 * i))); }
  void raw(const void* d, size_t n) {
    if (n == 0) return;
    size_t o = b.size(); b.resize(o + n); memcpy(b.data() + o, d, n);
  }
  void str8(const std::string& s) { u8((uint8_t)s.size()); raw(s.data(), s.size()); }
  void vec16(const std::vector<uint8_t>& v) { u16((uint16_t)v.size()); raw(v.data(), v.size()); }
};
struct Reader {
  const uint8_t* p; size_t n, i = 0; bool ok = true;
  Reader(const uint8_t* d, size_t l) : p(d), n(l) {}
  Reader(const std::vector<uint8_t>& v) : p(v.data()), n(v.size()) {}
  uint8_t u8() { if (i + 1 > n) { ok = false; return 0; } return p[i++]; }
  uint16_t u16() { uint16_t a = u8(), b = u8(); return (uint16_t)((a << 8) | b); }
  uint32_t u24() { uint32_t a = u8(), b = u8(), c = u8(); return (a << 16) | (b << 8) | c; }
  int64_t i64() { uint64_t x = 0; for (int k = 0; k < 8; k++) x = (x << 8) | u8(); return (int64_t)x; }
  size_t rem() const { return i <= n ? n - i : 0; }
  void take(uint8_t* d, size_t k) {
    if (k == 0) return;
    if (i + k > n) { ok = false; memset(d, 0, k); return; }
    memcpy(d, p + i, k); i += k;
  }
  std::vector<uint8_t> vec(size_t k) {
    std::vector<uint8_t> v(k);
    if (k == 0) return v;
    if (i + k > n) { ok = false; return v; }
    memcpy(v.data(), p + i, k); i += k; return v;
  }
};

// ===========================================================================
//  Section 2 — SHA-256 (FIPS 180-4)
// ===========================================================================

struct Sha256 {
  static const size_t DIGEST = 32, BLOCK = 64;
  uint32_t h[8]; uint8_t buf[64]; uint64_t nbytes; size_t buflen;
  Sha256() { init(); }      // the Connection transcript was never init()ed: random start state per side

  void init() {
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(h, iv, sizeof h); nbytes = 0; buflen = 0;
  }
  static void transform(uint32_t st[8], const uint8_t p[64]) {
    static const uint32_t K[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load32_be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >> 3);
      uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],hh=st[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
      uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + mj;
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=hh;
  }
  void update(const void* data, size_t len) {
    if (len == 0) return;                          // (data may be NULL then)
    const uint8_t* p = (const uint8_t*)data; nbytes += len;
    if (buflen) {
      size_t want = 64 - buflen; if (want > len) want = len;
      memcpy(buf + buflen, p, want); buflen += want; p += want; len -= want;
      if (buflen == 64) { transform(h, buf); buflen = 0; }
    }
    while (len >= 64) { transform(h, p); p += 64; len -= 64; }
    if (len) { memcpy(buf, p, len); buflen = len; }
  }
  void final(uint8_t out[32]) {
    uint64_t bits = nbytes * 8;
    uint8_t pad = 0x80; update(&pad, 1);
    uint8_t z = 0; while (buflen != 56) update(&z, 1);
    uint8_t lenb[8]; store64_be(lenb, bits); update(lenb, 8);
    for (int i = 0; i < 8; i++) store32_be(out + 4 * i, h[i]);
    init();
  }
};
static void sha256(const void* d, size_t n, uint8_t out[32]) {
  Sha256 s; s.init(); s.update(d, n); s.final(out);
}

// ===========================================================================
//  Section 3 — SHA-512 (needed by Ed25519)
// ===========================================================================

struct Sha512 {
  static const size_t DIGEST = 64, BLOCK = 128;
  uint64_t h[8]; uint8_t buf[128]; uint64_t nbytes; size_t buflen;
  Sha512() { init(); }

  void init() {
    static const uint64_t iv[8] = {
      0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
      0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
      0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
    memcpy(h, iv, sizeof h); nbytes = 0; buflen = 0;
  }
  static void transform(uint64_t st[8], const uint8_t p[128]) {
    static const uint64_t K[80] = {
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
      0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load64_be(p + 8 * i);
    for (int i = 16; i < 80; i++) {
      uint64_t s0 = rotr64(w[i-15],1) ^ rotr64(w[i-15],8) ^ (w[i-15] >> 7);
      uint64_t s1 = rotr64(w[i-2],19) ^ rotr64(w[i-2],61) ^ (w[i-2] >> 6);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],hv=st[7];
    for (int i = 0; i < 80; i++) {
      uint64_t S1 = rotr64(e,14) ^ rotr64(e,18) ^ rotr64(e,41);
      uint64_t ch = (e & f) ^ (~e & g);
      uint64_t t1 = hv + S1 + ch + K[i] + w[i];
      uint64_t S0 = rotr64(a,28) ^ rotr64(a,34) ^ rotr64(a,39);
      uint64_t mj = (a & b) ^ (a & c) ^ (b & c);
      uint64_t t2 = S0 + mj;
      hv=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=hv;
  }
  void update(const void* data, size_t len) {
    if (len == 0) return;                          // (data may be NULL then)
    const uint8_t* p = (const uint8_t*)data; nbytes += len;
    if (buflen) {
      size_t want = 128 - buflen; if (want > len) want = len;
      memcpy(buf + buflen, p, want); buflen += want; p += want; len -= want;
      if (buflen == 128) { transform(h, buf); buflen = 0; }
    }
    while (len >= 128) { transform(h, p); p += 128; len -= 128; }
    if (len) { memcpy(buf, p, len); buflen = len; }
  }
  void final(uint8_t out[64]) {
    uint64_t bits = nbytes * 8;
    uint8_t pad = 0x80; update(&pad, 1);
    uint8_t z = 0; while (buflen != 112) update(&z, 1);
    uint8_t lenb[16]; memset(lenb, 0, 8); store64_be(lenb + 8, bits);
    update(lenb, 16);
    for (int i = 0; i < 8; i++) store64_be(out + 8 * i, h[i]);
    init();
  }
};
static void sha512(const void* d, size_t n, uint8_t out[64]) {
  Sha512 s; s.init(); s.update(d, n); s.final(out);
}

// ===========================================================================
//  Section 4 — HMAC and HKDF (RFC 2104 / 5869), generic over the hash
// ===========================================================================

template <class H>
static void hmac_calc(const uint8_t* key, size_t keylen,
                      const uint8_t* const* parts, const size_t* lens, size_t nparts,
                      uint8_t* out) {
  uint8_t k0[H::BLOCK] = {0};
  if (keylen > H::BLOCK) { H h; h.init(); h.update(key, keylen); h.final(k0); }
  else memcpy(k0, key, keylen);
  uint8_t inner[H::DIGEST];
  { H h; h.init();
    for (size_t i = 0; i < H::BLOCK; i++) { uint8_t x = (uint8_t)(k0[i] ^ 0x36); h.update(&x, 1); }
    for (size_t i = 0; i < nparts; i++) h.update(parts[i], lens[i]);
    h.final(inner); }
  { H h; h.init();
    for (size_t i = 0; i < H::BLOCK; i++) { uint8_t x = (uint8_t)(k0[i] ^ 0x5c); h.update(&x, 1); }
    h.update(inner, H::DIGEST);
    h.final(out); }
}
static void hmac256(const uint8_t* key, size_t keylen,
                    const uint8_t* data, size_t len, uint8_t out[32]) {
  const uint8_t* parts[1] = { data }; size_t lens[1] = { len };
  hmac_calc<Sha256>(key, keylen, parts, lens, 1, out);
}

template <class H>
static void hkdf_extract(const uint8_t* salt, size_t saltlen,
                         const uint8_t* ikm, size_t ikmlen, uint8_t* prk) {
  if (salt == nullptr || saltlen == 0) {
    uint8_t zero[H::DIGEST] = {0};
    hmac_calc<H>(zero, H::DIGEST, &ikm, &ikmlen, 1, prk);
  } else {
    hmac_calc<H>(salt, saltlen, &ikm, &ikmlen, 1, prk);
  }
}
template <class H>
static void hkdf_expand(const uint8_t* prk, size_t prklen,
                        const uint8_t* info, size_t infolen,
                        uint8_t* out, size_t outlen) {
  uint8_t t[H::DIGEST]; size_t tlen = 0; uint8_t ctr = 1;
  while (outlen > 0) {
    uint8_t k0[H::BLOCK] = {0};
    memcpy(k0, prk, prklen);
    uint8_t inner[H::DIGEST];
    { H x; x.init();
      for (size_t i = 0; i < H::BLOCK; i++) { uint8_t c = (uint8_t)(k0[i] ^ 0x36); x.update(&c,1); }
      if (tlen) x.update(t, tlen);
      if (infolen) x.update(info, infolen);
      x.update(&ctr, 1); x.final(inner); }
    { H x; x.init();
      for (size_t i = 0; i < H::BLOCK; i++) { uint8_t c = (uint8_t)(k0[i] ^ 0x5c); x.update(&c,1); }
      x.update(inner, H::DIGEST); x.final(t); }
    tlen = H::DIGEST;
    size_t take = outlen < H::DIGEST ? outlen : H::DIGEST;
    memcpy(out, t, take); out += take; outlen -= take; ctr++;
  }
}

// ===========================================================================
//  Section 5 — ChaCha20 (RFC 8439)
// ===========================================================================

#define MTLS_QR(a,b,c,d) \
  a += b; d ^= a; d = rotl32(d, 16); \
  c += d; b ^= c; b = rotl32(b, 12); \
  a += b; d ^= a; d = rotl32(d, 8);  \
  c += d; b ^= c; b = rotl32(b, 7);

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) {
  uint32_t s[16], x[16];
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (int i = 0; i < 8; i++) s[4 + i] = load32_le(key + 4 * i);
  s[12] = counter;
  s[13] = load32_le(nonce); s[14] = load32_le(nonce + 4); s[15] = load32_le(nonce + 8);
  memcpy(x, s, sizeof s);
  for (int i = 0; i < 10; i++) {
    MTLS_QR(x[0],x[4],x[8],x[12]); MTLS_QR(x[1],x[5],x[9],x[13]);
    MTLS_QR(x[2],x[6],x[10],x[14]); MTLS_QR(x[3],x[7],x[11],x[15]);
    MTLS_QR(x[0],x[5],x[10],x[15]); MTLS_QR(x[1],x[6],x[11],x[12]);
    MTLS_QR(x[2],x[7],x[8],x[13]);  MTLS_QR(x[3],x[4],x[9],x[14]);
  }
  for (int i = 0; i < 16; i++) store32_le(out + 4 * i, x[i] + s[i]);
}
static void chacha20_xor(const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12],
                         const uint8_t* in, uint8_t* out, size_t len) {
  uint8_t block[64];
  while (len > 0) {
    chacha20_block(key, counter++, nonce, block);
    size_t take = len < 64 ? len : 64;
    for (size_t i = 0; i < take; i++) out[i] = in[i] ^ block[i];
    in += take; out += take; len -= take;
  }
}

// ===========================================================================
//  Section 6 — Poly1305 (RFC 8439, "donna"-style 26-bit limbs)
// ===========================================================================

struct Poly1305 {
  uint32_t r[5], h[5], pad[4];
  size_t leftover = 0;
  uint8_t buffer[16];                             // Poly1305 blocks are 16 bytes (was 17)
  bool is_final = false;

  void init(const uint8_t key[32]) {
    uint32_t t0 = load32_le(key + 0),  t1 = load32_le(key + 3);
    uint32_t t2 = load32_le(key + 6),  t3 = load32_le(key + 9);
    uint32_t t4 = load32_le(key + 12);
    r[0] = t0 & 0x3ffffff;
    r[1] = ((t1 >> 2) | (t0 << 30)) & 0x3ffff03;
    r[2] = ((t2 >> 4) | (t1 << 28)) & 0x3ffc0ff;
    r[3] = ((t3 >> 6) | (t2 << 26)) & 0x3f03fff;
    r[4] = (t4 >> 8) & 0x00fffff;
    for (int i = 0; i < 4; i++) pad[i] = load32_le(key + 16 + 4 * i);
    memset(h, 0, sizeof h); leftover = 0; is_final = false;
  }
  void process(const uint8_t* m) {
    uint32_t hibit = is_final ? 0 : (1u << 24);
    uint32_t r0=r[0], r1=r[1], r2=r[2], r3=r[3], r4=r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint64_t d0,d1,d2,d3,d4;
    uint32_t c;
    h[0] += load32_le(m + 0) & 0x3ffffff;
    h[1] += (load32_le(m + 3) >> 2) & 0x3ffffff;
    h[2] += (load32_le(m + 6) >> 4) & 0x3ffffff;
    h[3] += (load32_le(m + 9) >> 6) & 0x3ffffff;
    h[4] += (load32_le(m + 12) >> 8) | hibit;
    d0 = (uint64_t)h[0]*r0 + (uint64_t)h[1]*s4 + (uint64_t)h[2]*s3 + (uint64_t)h[3]*s2 + (uint64_t)h[4]*s1;
    d1 = (uint64_t)h[0]*r1 + (uint64_t)h[1]*r0 + (uint64_t)h[2]*s4 + (uint64_t)h[3]*s3 + (uint64_t)h[4]*s2;
    d2 = (uint64_t)h[0]*r2 + (uint64_t)h[1]*r1 + (uint64_t)h[2]*r0 + (uint64_t)h[3]*s4 + (uint64_t)h[4]*s3;
    d3 = (uint64_t)h[0]*r3 + (uint64_t)h[1]*r2 + (uint64_t)h[2]*r1 + (uint64_t)h[3]*r0 + (uint64_t)h[4]*s4;
    d4 = (uint64_t)h[0]*r4 + (uint64_t)h[1]*r3 + (uint64_t)h[2]*r2 + (uint64_t)h[3]*r1 + (uint64_t)h[4]*r0;
    c = (uint32_t)(d0 >> 26); h[0] = (uint32_t)d0 & 0x3ffffff; d1 += c;
    c = (uint32_t)(d1 >> 26); h[1] = (uint32_t)d1 & 0x3ffffff; d2 += c;
    c = (uint32_t)(d2 >> 26); h[2] = (uint32_t)d2 & 0x3ffffff; d3 += c;
    c = (uint32_t)(d3 >> 26); h[3] = (uint32_t)d3 & 0x3ffffff; d4 += c;
    c = (uint32_t)(d4 >> 26); h[4] = (uint32_t)d4 & 0x3ffffff; h[0] += c * 5;
    c = h[0] >> 26;           h[0] &= 0x3ffffff;                 h[1] += c;
  }
  void update(const uint8_t* p, size_t n) {
    while (n > 0) {
      size_t want = 16 - leftover; if (want > n) want = n;
      memcpy(buffer + leftover, p, want);
      leftover += want; p += want; n -= want;
      if (leftover == 16) { process(buffer); leftover = 0; }
    }
  }
  void final(uint8_t mac[16]) {
    uint32_t c, g0, g1, g2, g3, g4, mask;
    uint64_t f;
    if (leftover) {
      size_t i = leftover;
      buffer[i++] = 1;
      for (; i < 16; i++) buffer[i] = 0;
      is_final = true;
      process(buffer);
    }
    c = h[1] >> 26; h[1] &= 0x3ffffff; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3ffffff; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3ffffff; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3ffffff; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += c;
    g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h[4] + c - (1u << 26);
    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h[0] = (h[0] & mask) | g0; h[1] = (h[1] & mask) | g1;
    h[2] = (h[2] & mask) | g2; h[3] = (h[3] & mask) | g3;
    h[4] = (h[4] & mask) | g4;
    uint32_t f0 = h[0] | (h[1] << 26);
    uint32_t f1 = (h[1] >> 6) | (h[2] << 20);
    uint32_t f2 = (h[2] >> 12) | (h[3] << 14);
    uint32_t f3 = (h[3] >> 18) | (h[4] << 8);
    f = (uint64_t)f0 + pad[0];             f0 = (uint32_t)f;
    f = (uint64_t)f1 + pad[1] + (f >> 32); f1 = (uint32_t)f;
    f = (uint64_t)f2 + pad[2] + (f >> 32); f2 = (uint32_t)f;
    f = (uint64_t)f3 + pad[3] + (f >> 32); f3 = (uint32_t)f;
    store32_le(mac + 0, f0); store32_le(mac + 4, f1);
    store32_le(mac + 8, f2); store32_le(mac + 12, f3);
  }
};

// ===========================================================================
//  Section 7 — ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)
// ===========================================================================

static void poly_pad16(Poly1305& p, size_t len) {
  static const uint8_t zeros[16] = {0};
  size_t rem = len % 16;
  if (rem) p.update(zeros, 16 - rem);
}
static bool aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t* ad, size_t adlen,
                      const uint8_t* pt, size_t ptlen,
                      std::vector<uint8_t>& out_ct_tag) {
  uint8_t polykey[64];
  chacha20_block(key, 0, nonce, polykey);         // counter 0 -> one-time key
  out_ct_tag.resize(ptlen + 16);
  chacha20_xor(key, 1, nonce, pt, out_ct_tag.data(), ptlen); // counter 1+
  Poly1305 p; p.init(polykey);
  if (adlen) p.update(ad, adlen);
  poly_pad16(p, adlen);
  if (ptlen) p.update(out_ct_tag.data(), ptlen);
  poly_pad16(p, ptlen);
  uint8_t lens[16]; store64_le(lens, adlen); store64_le(lens + 8, ptlen);
  p.update(lens, 16);
  p.final(out_ct_tag.data() + ptlen);
  return true;
}
static bool aead_open(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t* ad, size_t adlen,
                      const uint8_t* ct_tag, size_t len,   // ct || tag(16)
                      std::vector<uint8_t>& out_pt) {
  if (len < 16) return false;
  size_t ctlen = len - 16;
  uint8_t polykey[64];
  chacha20_block(key, 0, nonce, polykey);
  Poly1305 p; p.init(polykey);
  if (adlen) p.update(ad, adlen);
  poly_pad16(p, adlen);
  if (ctlen) p.update(ct_tag, ctlen);
  poly_pad16(p, ctlen);
  uint8_t lens[16]; store64_le(lens, adlen); store64_le(lens + 8, ctlen);
  p.update(lens, 16);
  uint8_t tag[16]; p.final(tag);
  uint8_t diff = 0;                          // constant-time compare
  for (int i = 0; i < 16; i++) diff |= tag[i] ^ ct_tag[ctlen + i];
  if (diff != 0) return false;
  out_pt.resize(ctlen);
  chacha20_xor(key, 1, nonce, ct_tag, out_pt.data(), ctlen);
  return true;
}

// ===========================================================================
//  Section 8 — field arithmetic mod p = 2^255-19
//              10 signed limbs; even limbs 26 bits, odd limbs 25 bits.
//              weight(i) = 2^ceil(25.5*i); 2^255 == 19.
// ===========================================================================

struct fe { int64_t v[10]; };
static const int FBITS[10] = { 26,25,26,25,26,25,26,25,26,25 };

static inline int64_t fe_carry_div(int64_t x, int b) {
  int64_t M = (int64_t)1 << b;
  x += M >> 1;                                  // rounding carry
  if (x >= 0) return x >> b;
  return -(((-x) + M - 1) >> b);                // floor for negatives
}
static void fe_carry(fe& f) {
  for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < 10; i++) {
      int64_t c = fe_carry_div(f.v[i], FBITS[i]);
      f.v[i] -= c * ((int64_t)1 << FBITS[i]);   // (c may be negative: no << on it)
      if (i < 9) f.v[i + 1] += c;
      else       f.v[0]     += c * 19;          // 2^255 == 19
    }
}
static fe fe_zero() { fe r; memset(&r, 0, sizeof r); return r; }
static fe fe_one()  { fe r = fe_zero(); r.v[0] = 1; return r; }
static fe fe_small(int64_t x) { fe r = fe_zero(); r.v[0] = x; fe_carry(r); return r; }
static fe fe_add(fe a, fe b) { fe r; for (int i=0;i<10;i++) r.v[i]=a.v[i]+b.v[i]; fe_carry(r); return r; }
static fe fe_sub(fe a, fe b) { fe r; for (int i=0;i<10;i++) r.v[i]=a.v[i]-b.v[i]; fe_carry(r); return r; }
static fe fe_neg(fe a)       { fe r; for (int i=0;i<10;i++) r.v[i]=-a.v[i];       fe_carry(r); return r; }
static fe fe_mul2(fe a)      { return fe_add(a, a); }

static fe fe_mul(fe a, fe b) {
  fe_carry(a); fe_carry(b);
  int64_t r[10] = {0};
  for (int i = 0; i < 10; i++)
    for (int j = 0; j < 10; j++) {
      int64_t prod = a.v[i] * b.v[j];
      int k = i + j;
      int both_odd = (i & 1) && (j & 1);
      // odd-limb weights carry an extra factor of 2 (ceil(25.5i)+ceil(25.5j))
      if (k >= 10) { k -= 10; prod *= both_odd ? 38 : 19; }  // fold by 2^255==19
      else if (both_odd) prod *= 2;
      r[k] += prod;
    }
  fe o; memcpy(o.v, r, sizeof r); fe_carry(o); return o;
}
static fe fe_sq(fe a) { return fe_mul(a, a); }

static fe fe_frombytes(const uint8_t b[32]) {   // top bit masked by caller if needed
  fe r = fe_zero();
  uint64_t acc = 0; int accbits = 0, pos = 0;
  for (int k = 0; k < 10; k++) {
    int bits = FBITS[k];
    while (accbits < bits) {
      uint8_t byte = b[pos++];
      if (pos == 32) byte &= 0x7f;              // 255-bit field
      acc |= (uint64_t)byte << accbits; accbits += 8;
    }
    r.v[k] = (int64_t)(acc & (((uint64_t)1 << bits) - 1));
    acc >>= bits; accbits -= bits;
  }
  return r;
}
static void fe_tobytes(uint8_t out[32], fe f) {
  // add 2p so everything is non-negative, floor-carry into [0, 2^255),
  // then conditionally subtract p via the "+19 and look at overflow" trick.
  static const int64_t p2[10] = { 0x7ffffda,0x3fffffe,0x7fffffe,0x3fffffe,0x7fffffe,
                                  0x3fffffe,0x7fffffe,0x3fffffe,0x7fffffe,0x3fffffe };
  for (int i = 0; i < 10; i++) f.v[i] += p2[i];
  for (int pass = 0; pass < 3; pass++)
    for (int i = 0; i < 10; i++) {
      int64_t c = f.v[i] >> FBITS[i];           // inputs non-negative here
      f.v[i] -= c << FBITS[i];
      if (i < 9) f.v[i + 1] += c; else f.v[0] += c * 19;
    }
  uint8_t t[32]; memset(t, 0, 32);
  uint64_t acc = 0; int accbits = 0, pos = 0;
  for (int k = 0; k < 10; k++) {
    acc |= (uint64_t)f.v[k] << accbits; accbits += FBITS[k];
    while (accbits >= 8) { t[pos++] = (uint8_t)acc; acc >>= 8; accbits -= 8; }
  }
  if (pos < 32) t[pos] = (uint8_t)acc;          // the last 7 bits (255 = 31*8 + 7) were never written
  t[31] &= 0x7f;
  uint8_t u[32]; memcpy(u, t, 32);
  uint16_t c = 19;
  for (int i = 0; i < 32; i++) { c = (uint16_t)(c + u[i]); u[i] = (uint8_t)c; c >>= 8; }
  uint8_t overflow = (uint8_t)(u[31] >> 7);
  u[31] &= 0x7f;
  memcpy(out, overflow ? u : t, 32);
}
static void fe_pow(fe& out, fe base, const uint8_t exp[32]) {
  fe r = fe_one();
  for (int i = 254; i >= 0; i--) {
    r = fe_sq(r);
    if ((exp[i >> 3] >> (i & 7)) & 1) r = fe_mul(r, base);
  }
  out = r;
}
static fe fe_inv(fe a) {                        // a^(p-2), p-2 = 2^255-21
  uint8_t e[32]; memset(e, 0xff, 32); e[0] = 0xeb; e[31] = 0x7f;
  fe r; fe_pow(r, a, e); return r;
}
static bool fe_iszero(fe a) { uint8_t t[32]; fe_tobytes(t, a); for (int i=0;i<32;i++) if (t[i]) return false; return true; }
static bool fe_eq(fe a, fe b) { uint8_t x[32], y[32]; fe_tobytes(x,a); fe_tobytes(y,b); return memcmp(x,y,32)==0; }

// ===========================================================================
//  Section 9 — X25519 ECDH (RFC 7748), Montgomery ladder
// ===========================================================================

static void fe_cswap(fe& a, fe& b, int64_t swap) {
  int64_t mask = -swap;
  for (int i = 0; i < 10; i++) {
    int64_t t = mask & (a.v[i] ^ b.v[i]);
    a.v[i] ^= t; b.v[i] ^= t;
  }
}
static void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t upoint[32]) {
  uint8_t k[32], u[32];
  memcpy(k, scalar, 32); memcpy(u, upoint, 32);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;      // clamp
  u[31] &= 127;
  fe x1 = fe_frombytes(u);
  fe x2 = fe_one(), z2 = fe_zero(), x3 = x1, z3 = fe_one();
  fe a24 = fe_small(121665);                    // (A+2)/4 for curve25519
  int64_t swap = 0;
  for (int t = 254; t >= 0; t--) {
    int64_t bit = (k[t >> 3] >> (t & 7)) & 1;
    swap ^= bit;
    fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
    swap = bit;
    fe A  = fe_add(x2, z2), AA = fe_sq(A);
    fe B  = fe_sub(x2, z2), BB = fe_sq(B);
    fe E  = fe_sub(AA, BB);
    fe C  = fe_add(x3, z3), D  = fe_sub(x3, z3);
    fe DA = fe_mul(D, A),   CB = fe_mul(C, B);
    x3 = fe_sq(fe_add(DA, CB));
    z3 = fe_mul(x1, fe_sq(fe_sub(DA, CB)));
    x2 = fe_mul(AA, BB);
    z2 = fe_mul(E, fe_add(AA, fe_mul(a24, E)));
  }
  fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
  fe r = fe_mul(x2, fe_inv(z2));
  fe_tobytes(out, r);
}
static void x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
  uint8_t u[32] = {0}; u[0] = 9;                // base point u = 9
  x25519(out, scalar, u);
}

// ===========================================================================
//  Section 10 — scalar arithmetic mod L (Ed25519 group order), portable
//               32-bit-word bignum, bit-wise reduction (simple + obviously
//               correct; not constant time — fine for a reference impl).
// ===========================================================================

struct BN { uint32_t w[32]; };                  // little-endian, 1024 bits
static const uint32_t Lw[8] = { 0x5cf5d3edu, 0x5812631au, 0xa2f79cd6u, 0x14def9deu,   // (word 2 was byte-swapped)
                                0, 0, 0, 0x10000000u };
static void bn_zero(BN& r) { memset(&r, 0, sizeof r); }
static void bn_frombytes(BN& r, const uint8_t* in, size_t n) {
  bn_zero(r);
  if (n > 128) n = 128;
  for (size_t i = 0; i < n; i++) r.w[i >> 2] |= (uint32_t)in[i] << (8 * (i & 3));
}
static void bn_tobytes(uint8_t* out, size_t n, const BN& r) {
  for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(r.w[i >> 2] >> (8 * (i & 3)));
}
static void bn_shl1(BN& r) {
  uint32_t carry = 0;
  for (int i = 0; i < 32; i++) { uint32_t nc = r.w[i] >> 31; r.w[i] = (r.w[i] << 1) | carry; carry = nc; }
}
static int bn_cmp_L(const BN& r) {              // >0 if r > L, 0 equal, <0 less
  for (int i = 31; i >= 8; i--) if (r.w[i]) return 1;
  for (int i = 7; i >= 0; i--) { if (r.w[i] != Lw[i]) return r.w[i] > Lw[i] ? 1 : -1; }
  return 0;
}
static void bn_sub_L(BN& r) {
  uint64_t borrow = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t t = (uint64_t)r.w[i] - Lw[i] - borrow;
    r.w[i] = (uint32_t)t; borrow = (t >> 63) & 1;
  }
}
static void bn_reduce_L(uint8_t out[32], const uint8_t* in, size_t n) {
  BN r; bn_zero(r);
  for (int bit = (int)(n * 8) - 1; bit >= 0; bit--) {
    bn_shl1(r);
    if ((in[bit >> 3] >> (bit & 7)) & 1) r.w[0] |= 1;
    if (bn_cmp_L(r) >= 0) bn_sub_L(r);
  }
  bn_tobytes(out, 32, r);
}
static void bn_mulmod_L(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  BN A, B, O; bn_frombytes(A, a, 32); bn_frombytes(B, b, 32); bn_zero(O);
  for (int i = 0; i < 8; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 8; j++) {
      uint64_t t = (uint64_t)A.w[i] * B.w[j] + O.w[i + j] + carry;
      O.w[i + j] = (uint32_t)t; carry = t >> 32;
    }
    O.w[i + 8] = (uint32_t)carry;
  }
  uint8_t prod[64]; bn_tobytes(prod, 64, O);
  bn_reduce_L(out, prod, 64);
}
static void bn_addmod_L(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  BN R; bn_zero(R);
  uint64_t carry = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t t = (uint64_t)a[4*i] + 0; (void)t;
  }
  uint32_t ca[8], cb[8];
  memcpy(ca, a, 32); memcpy(cb, b, 32);
  carry = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t t = (uint64_t)ca[i] + cb[i] + carry;
    R.w[i] = (uint32_t)t; carry = t >> 32;
  }
  R.w[8] = (uint32_t)carry;
  if (bn_cmp_L(R) >= 0) bn_sub_L(R);
  bn_tobytes(out, 32, R);
}

// ===========================================================================
//  Section 11 — Ed25519 (RFC 8032) on twisted Edwards curve (-x^2+y^2 = 1+dx^2y^2)
// ===========================================================================

struct ge { fe X, Y, Z, T; };

struct EdParams { fe d, d2, sqrtm1; ge B; };
static bool ge_decompress(ge& P, const uint8_t in[32], const fe& d, const fe& sqrtm1);
static const EdParams& ed_params() {
  static EdParams p = [] {
    EdParams q;
    q.d  = fe_neg(fe_mul(fe_small(121665), fe_inv(fe_small(121666)))); // d = -121665/121666
    q.d2 = fe_mul2(q.d);
    static const uint8_t e_p14[32] = { 0xfb,  // (p-1)/4 = 2^253 - 5
      0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
      0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x1f };
    fe_pow(q.sqrtm1, fe_small(2), e_p14);      // sqrt(-1)
    fe y = fe_mul(fe_small(4), fe_inv(fe_small(5)));  // base point y = 4/5
    uint8_t yb[32]; fe_tobytes(yb, y); yb[31] &= 0x7f; // sign bit 0 (x even)
    ge_decompress(q.B, yb, q.d, q.sqrtm1);
    return q;
  }();
  return p;
}

// complete addition formulas (Hisil-Wong-Carter-Dawson, extended coords, a=-1)
static ge ge_add(const ge& p, const ge& q) {
  fe A = fe_mul(fe_sub(p.Y, p.X), fe_sub(q.Y, q.X));
  fe B = fe_mul(fe_add(p.Y, p.X), fe_add(q.Y, q.X));
  fe C = fe_mul(fe_mul(p.T, ed_params().d2), q.T);
  fe D = fe_mul2(fe_mul(p.Z, q.Z));
  fe E = fe_sub(B, A), F = fe_sub(D, C), G = fe_add(D, C), H = fe_add(B, A);
  ge r; r.X = fe_mul(E, F); r.Y = fe_mul(G, H); r.Z = fe_mul(F, G); r.T = fe_mul(E, H);
  return r;
}
static ge ge_dbl(const ge& p) {
  fe A = fe_sq(p.X), B = fe_sq(p.Y), C = fe_mul2(fe_sq(p.Z));
  fe D = fe_neg(A);                             // a = -1
  fe E = fe_sub(fe_sq(fe_add(p.X, p.Y)), fe_add(A, B));
  fe G = fe_add(D, B), F = fe_sub(G, C), H = fe_sub(D, B);
  ge r; r.X = fe_mul(E, F); r.Y = fe_mul(G, H); r.Z = fe_mul(F, G); r.T = fe_mul(E, H);
  return r;
}
static ge ge_neutral() { ge r; r.X = fe_zero(); r.Y = fe_one(); r.Z = fe_one(); r.T = fe_zero(); return r; }
static ge ge_scalarmult(const ge& P, const uint8_t scalar[32]) {
  ge R = ge_neutral();
  for (int i = 255; i >= 0; i--) {
    R = ge_dbl(R);
    if ((scalar[i >> 3] >> (i & 7)) & 1) R = ge_add(R, P);
  }
  return R;
}
static void ge_encode(uint8_t out[32], const ge& P) {
  fe zi = fe_inv(P.Z);
  fe x = fe_mul(P.X, zi), y = fe_mul(P.Y, zi);
  uint8_t xb[32]; fe_tobytes(xb, x);
  fe_tobytes(out, y);
  out[31] |= (uint8_t)((xb[0] & 1) << 7);
}
static bool ge_decompress(ge& P, const uint8_t in[32], const fe& d, const fe& sqrtm1) {
  uint8_t yb[32]; memcpy(yb, in, 32);
  int sign = yb[31] >> 7; yb[31] &= 0x7f;
  fe y = fe_frombytes(yb);
  uint8_t yc[32]; fe_tobytes(yc, y);
  if (memcmp(yc, yb, 32) != 0) return false;    // non-canonical y
  fe y2 = fe_sq(y);
  fe u = fe_sub(y2, fe_one());                  // u = y^2 - 1
  fe v = fe_add(fe_mul(d, y2), fe_one());       // v = d y^2 + 1
  fe v3 = fe_mul(fe_sq(v), v);
  fe v7 = fe_mul(fe_sq(v3), v);
  static const uint8_t e_p58[32] = { 0xfd,      // (p-5)/8 = 2^252 - 3
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f };
  fe t; fe_pow(t, fe_mul(u, v7), e_p58);
  fe x = fe_mul(fe_mul(u, v3), t);
  fe vx2 = fe_mul(v, fe_sq(x));
  if (!fe_eq(vx2, u)) {
    if (!fe_eq(vx2, fe_neg(u))) return false;
    x = fe_mul(x, sqrtm1);
  }
  if (fe_iszero(x) && sign) return false;
  uint8_t xb[32]; fe_tobytes(xb, x);
  if ((xb[0] & 1) != sign) x = fe_neg(x);
  P.X = x; P.Y = y; P.Z = fe_one(); P.T = fe_mul(x, y);
  return true;
}
static bool ge_frombytes(ge& P, const uint8_t in[32]) {
  return ge_decompress(P, in, ed_params().d, ed_params().sqrtm1);
}

void ed25519_keypair(const uint8_t seed[32], uint8_t pk[32]) {
  uint8_t h[64]; sha512(seed, 32, h);
  h[0] &= 248; h[31] &= 127; h[31] |= 64;
  ge_encode(pk, ge_scalarmult(ed_params().B, h));
}
void ed25519_sign(const uint8_t seed[32], const uint8_t* m, size_t mlen, uint8_t sig[64]) {
  uint8_t h[64]; sha512(seed, 32, h);
  h[0] &= 248; h[31] &= 127; h[31] |= 64;       // scalar a
  uint8_t pk[32]; ge_encode(pk, ge_scalarmult(ed_params().B, h));
  uint8_t r64[64];
  { Sha512 s; s.init(); s.update(h + 32, 32); s.update(m, mlen); s.final(r64); }
  uint8_t r[32]; bn_reduce_L(r, r64, 64);
  uint8_t Rb[32]; ge_encode(Rb, ge_scalarmult(ed_params().B, r));
  uint8_t k64[64];
  { Sha512 s; s.init(); s.update(Rb, 32); s.update(pk, 32); s.update(m, mlen); s.final(k64); }
  uint8_t k[32]; bn_reduce_L(k, k64, 64);
  uint8_t S[32]; bn_mulmod_L(S, k, h); bn_addmod_L(S, S, r);
  memcpy(sig, Rb, 32); memcpy(sig + 32, S, 32);
}
bool ed25519_verify(const uint8_t pk[32], const uint8_t* m, size_t mlen, const uint8_t sig[64]) {
  ge A, R;
  if (!ge_frombytes(A, pk)) return false;
  if (!ge_frombytes(R, sig)) return false;
  uint8_t S[32]; memcpy(S, sig + 32, 32);
  uint8_t Sr[32]; bn_reduce_L(Sr, S, 32);       // reject S >= L
  if (memcmp(S, Sr, 32) != 0) return false;
  uint8_t k64[64];
  { Sha512 s; s.init(); s.update(sig, 32); s.update(pk, 32); s.update(m, mlen); s.final(k64); }
  uint8_t k[32]; bn_reduce_L(k, k64, 64);
  uint8_t lhs[32], rhs[32];
  ge_encode(lhs, ge_scalarmult(ed_params().B, S));
  ge_encode(rhs, ge_add(R, ge_scalarmult(A, k)));
  return memcmp(lhs, rhs, 32) == 0;
}

// ===========================================================================
//  Section 12 — OS entropy
// ===========================================================================

static bool random_bytes(uint8_t* out, size_t n) {
#ifdef _WIN32
  return BCryptGenRandom(nullptr, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
  FILE* f = fopen("/dev/urandom", "rb");
  if (!f) return false;
  size_t got = fread(out, 1, n, f);
  fclose(f);
  return got == n;
#endif
}

// ===========================================================================
//  Section 13 — certificates (simple signed binary format, NOT X.509)
//
//  blob := "MTC1" | str8(subject) | pubkey(32) | i64(not_before) | i64(not_after)
//          | str8(issuer) | ed25519_sig(64)
//  signature covers everything before the 64-byte signature.
// ===========================================================================

struct CertInfo {
  std::string subject, issuer;
  uint8_t pubkey[32];
  int64_t not_before, not_after;
  std::vector<uint8_t> tbs, sig, raw;
};
static const char CERT_MAGIC[4] = { 'M','T','C','1' };

static std::vector<uint8_t> make_cert(const std::string& subject, const uint8_t pubkey[32],
                                      const std::string& issuer, const uint8_t issuer_seed[32]) {
  Writer w;
  w.raw(CERT_MAGIC, 4);
  w.str8(subject);
  w.raw(pubkey, 32);
  int64_t now = (int64_t)time(nullptr);
  w.i64(now - 86400);
  w.i64(now + 10LL * 365 * 86400);
  w.str8(issuer);
  uint8_t sig[64];
  ed25519_sign(issuer_seed, w.b.data(), w.b.size(), sig);
  w.raw(sig, 64);
  return w.b;
}
static bool parse_cert(const std::vector<uint8_t>& blob, CertInfo& out) {
  if (blob.size() < 4 + 1 + 32 + 16 + 1 + 64) return false;
  if (memcmp(blob.data(), CERT_MAGIC, 4) != 0) return false;
  Reader r(blob.data() + 4, blob.size() - 4);
  size_t slen = r.u8();
  std::vector<uint8_t> subj = r.vec(slen);          // bounds-checked (was read before the length check)
  out.subject.assign(subj.begin(), subj.end());
  r.take(out.pubkey, 32);
  out.not_before = r.i64(); out.not_after = r.i64();
  size_t ilen = r.u8();
  std::vector<uint8_t> iss = r.vec(ilen);
  out.issuer.assign(iss.begin(), iss.end());
  if (!r.ok || r.rem() != 64) return false;
  out.sig = r.vec(64);
  out.tbs.assign(blob.begin(), blob.end() - 64);
  out.raw = blob;
  return true;
}

// ===========================================================================
//  Section 14 — transports: abstract BIO, in-memory pipes, BSD/Winsock TCP
// ===========================================================================

struct BIO {
  virtual ~BIO() {}
  virtual int read(uint8_t* buf, size_t len) = 0;    // >0 bytes, 0 = EOF, <0 error
  virtual int write(const uint8_t* buf, size_t len) = 0; // all bytes or <0
};

class Pipe {
  std::mutex m_; std::condition_variable cv_;
  std::vector<uint8_t> data_; size_t rpos_ = 0; bool closed_ = false;
public:
  void push(const uint8_t* p, size_t n) {
    { std::lock_guard<std::mutex> l(m_); data_.insert(data_.end(), p, p + n); }
    cv_.notify_all();
  }
  void close() { { std::lock_guard<std::mutex> l(m_); closed_ = true; } cv_.notify_all(); }
  int pull(uint8_t* buf, size_t n) {
    std::unique_lock<std::mutex> l(m_);
    cv_.wait(l, [&] { return rpos_ < data_.size() || closed_; });
    size_t avail = data_.size() - rpos_;
    if (avail == 0) return 0;
    size_t k = avail < n ? avail : n;
    memcpy(buf, data_.data() + rpos_, k); rpos_ += k;
    if (rpos_ > 65536) { data_.erase(data_.begin(), data_.begin() + rpos_); rpos_ = 0; }
    return (int)k;
  }
};
struct PipeBIO : BIO {
  std::shared_ptr<Pipe> in, out;
  PipeBIO(std::shared_ptr<Pipe> i, std::shared_ptr<Pipe> o) : in(i), out(o) {}
  ~PipeBIO() override { out->close(); }
  int read(uint8_t* buf, size_t len) override { return in->pull(buf, len); }
  int write(const uint8_t* buf, size_t len) override { out->push(buf, len); return (int)len; }
};
static std::pair<std::shared_ptr<BIO>, std::shared_ptr<BIO>> pipe_pair() {
  auto p1 = std::make_shared<Pipe>(), p2 = std::make_shared<Pipe>();
  return { std::make_shared<PipeBIO>(p1, p2), std::make_shared<PipeBIO>(p2, p1) };
}

#ifdef _WIN32
using sock_t = SOCKET;
static const sock_t BAD_SOCK = INVALID_SOCKET;
static void sock_close(sock_t s) { closesocket(s); }
struct NetInit { NetInit() { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); } };
#else
using sock_t = int;
static const sock_t BAD_SOCK = -1;
static void sock_close(sock_t s) { ::close(s); }
struct NetInit { NetInit() {} };
#endif
static NetInit g_netinit;

struct SocketBIO : BIO {
  sock_t s;
  explicit SocketBIO(sock_t s_) : s(s_) {
    // a peer that stops talking must not hang us forever (the demo server serves one client at a time)
#ifdef _WIN32
    DWORD ms = 30000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof ms);
#else
    timeval tv; tv.tv_sec = 30; tv.tv_usec = 0; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
#  ifdef SO_NOSIGPIPE
    int one = 1; setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);   // macOS: no SIGPIPE
#  endif
#endif
  }
  ~SocketBIO() override { if (s != BAD_SOCK) sock_close(s); }
  int read(uint8_t* buf, size_t len) override {
    int r = recv(s, (char*)buf, (int)len, 0);
    return r;
  }
  int write(const uint8_t* buf, size_t len) override {
    size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
      int r = send(s, (const char*)buf + off, (int)(len - off), MSG_NOSIGNAL);  // a closed peer must not kill us
#else
      int r = send(s, (const char*)buf + off, (int)(len - off), 0);
#endif
      if (r <= 0) return -1;
      off += (size_t)r;
    }
    return (int)len;
  }
};
static sock_t tcp_listen(uint16_t port, uint16_t* actual_port, const char* bind_addr = "127.0.0.1") {
  sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == BAD_SOCK) return BAD_SOCK;
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof one);
  sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  if (inet_pton(AF_INET, bind_addr, &a.sin_addr) != 1) { sock_close(s); return BAD_SOCK; }
  a.sin_port = htons(port);
  if (bind(s, (sockaddr*)&a, sizeof a) || listen(s, 8)) { sock_close(s); return BAD_SOCK; }
  if (actual_port) {
    sockaddr_in b; socklen_t l = sizeof b;
    if (getsockname(s, (sockaddr*)&b, &l) == 0) *actual_port = ntohs(b.sin_port);
  }
  return s;
}
static sock_t tcp_connect(const char* host, uint16_t port) {
  addrinfo hints; memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  char portstr[8]; snprintf(portstr, sizeof portstr, "%u", port);
  if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return BAD_SOCK;
  sock_t s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (s == BAD_SOCK) { freeaddrinfo(res); return BAD_SOCK; }
  if (connect(s, res->ai_addr, (int)res->ai_addrlen) != 0) {
    sock_close(s); freeaddrinfo(res); return BAD_SOCK;
  }
  freeaddrinfo(res);
  int one = 1;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
  return s;
}

// ===========================================================================
//  Section 15 — the Minitls protocol: record layer, key schedule, handshake
// ===========================================================================

enum { OK = 0, ERR_IO = -1, ERR_PROTO = -2, ERR_CRYPTO = -3, ERR_CERT = -4, ERR_ALERT = -5 };

// record / handshake / alert constants (TLS-shaped, custom suite id)
enum : uint8_t { RT_ALERT = 21, RT_HANDSHAKE = 22, RT_APPDATA = 23 };
enum : uint8_t { HS_CLIENT_HELLO = 1, HS_SERVER_HELLO = 2, HS_CERTIFICATE = 11,
                 HS_CERT_VERIFY = 15, HS_FINISHED = 20 };
enum : uint8_t { AL_CLOSE_NOTIFY = 0, AL_UNEXPECTED = 10, AL_HANDSHAKE_FAIL = 40,
                 AL_BAD_CERT = 42, AL_CERT_EXPIRED = 45, AL_UNKNOWN_CA = 48,
                 AL_DECODE = 50, AL_DECRYPT = 51 };
static const uint16_t MTL_VER = 0x0304;
static const uint16_t SUITE_CHACHA20_POLY1305_SHA256 = 0x1303;
static const size_t MAX_RECORD = 16384 + 256;

struct Config {
  bool is_server = false;
  bool use_psk = false;
  std::string psk;                                // PSK mode secret
  std::string hostname;                           // client: expected cert subject
  std::vector<std::vector<uint8_t>> trusted_certs; // client: pinned CA certs
  std::vector<uint8_t> cert;                      // server: own certificate blob
  std::vector<uint8_t> key_seed;                  // server: Ed25519 seed (32 B)
};

struct Keys {
  bool active = false;
  uint8_t key[32]; uint8_t iv[12]; uint64_t seq = 0;
};

class Connection {
public:
  Connection(std::shared_ptr<BIO> bio, Config cfg) : bio_(bio), cfg_(cfg) {}

  int handshake();
  int write(const void* data, size_t n);
  int read(void* buf, size_t cap);                // >0 data, 0 clean EOF, <0 error
  int close();
  bool established() const { return established_; }
  const std::string& error() const { return err_; }
  const std::string& peer_subject() const { return peer_subject_; }

private:
  std::shared_ptr<BIO> bio_;
  Config cfg_;
  std::string err_, peer_subject_;
  bool established_ = false, closed_ = false;

  Sha256 transcript_;
  std::vector<uint8_t> hs_buf_;                   // buffered handshake fragments
  Keys send_hs_, recv_hs_, send_app_, recv_app_;
  uint8_t hs_secret_[32], fin_c_[32], fin_s_[32];
  std::vector<uint8_t> app_buf_; size_t app_pos_ = 0;

  // --- helpers
  int fail(int code, uint8_t alert, const std::string& msg);
  int io_read_exact(uint8_t* p, size_t n);
  int io_write(const std::vector<uint8_t>& v);
  int send_record_plain(uint8_t type, const uint8_t* p, size_t n);
  int send_encrypted(const std::vector<uint8_t>& payload, uint8_t inner, Keys& k);
  int send_alert(uint8_t code);
  int recv_record(uint8_t& type, std::vector<uint8_t>& payload);
  int next_hs_msg(uint8_t& type, std::vector<uint8_t>& body, std::vector<uint8_t>& raw);
  static void expand_label(const uint8_t secret[32], const char* label,
                           const uint8_t* ctx, size_t ctxlen, uint8_t* out, size_t outlen = 32);
  static Keys make_keys(const uint8_t secret[32]);
  void derive_handshake(const uint8_t shared[32], const uint8_t h1[32]);
  void derive_app(const uint8_t h_final[32]);
  int verify_cert(const std::vector<uint8_t>& blob, uint8_t out_pk[32]);
  int handshake_client();
  int handshake_server();
};

void Connection::expand_label(const uint8_t secret[32], const char* label,
                              const uint8_t* ctx, size_t ctxlen, uint8_t* out, size_t outlen) {
  std::string full = std::string("minitls ") + label;
  Writer w;
  w.u16((uint16_t)outlen);
  w.u8((uint8_t)full.size()); w.raw(full.data(), full.size());
  w.u8((uint8_t)ctxlen); if (ctxlen) w.raw(ctx, ctxlen);
  hkdf_expand<Sha256>(secret, 32, w.b.data(), w.b.size(), out, outlen);
}
Keys Connection::make_keys(const uint8_t secret[32]) {
  Keys k;
  expand_label(secret, "key", nullptr, 0, k.key, 32);
  expand_label(secret, "iv", nullptr, 0, k.iv, 12);
  k.active = true;
  return k;
}
void Connection::derive_handshake(const uint8_t shared[32], const uint8_t h1[32]) {
  uint8_t salt[32] = {0};
  if (cfg_.use_psk) sha256(cfg_.psk.data(), cfg_.psk.size(), salt);
  hkdf_extract<Sha256>(salt, 32, shared, 32, hs_secret_);
  uint8_t cs[32], ss[32];
  expand_label(hs_secret_, "client handshake traffic secret", h1, 32, cs);
  expand_label(hs_secret_, "server handshake traffic secret", h1, 32, ss);
  Keys kc = make_keys(cs), ks = make_keys(ss);
  send_hs_ = cfg_.is_server ? ks : kc;
  recv_hs_ = cfg_.is_server ? kc : ks;
  expand_label(cs, "finished", nullptr, 0, fin_c_);
  expand_label(ss, "finished", nullptr, 0, fin_s_);
}
void Connection::derive_app(const uint8_t h_final[32]) {
  uint8_t empty[32]; sha256("", 0, empty);
  uint8_t derived[32]; expand_label(hs_secret_, "derived", empty, 32, derived);
  uint8_t zeros[32] = {0}, master[32];
  hkdf_extract<Sha256>(derived, 32, zeros, 32, master);
  uint8_t cs[32], ss[32];
  expand_label(master, "client application traffic secret", h_final, 32, cs);
  expand_label(master, "server application traffic secret", h_final, 32, ss);
  Keys kc = make_keys(cs), ks = make_keys(ss);
  send_app_ = cfg_.is_server ? ks : kc;
  recv_app_ = cfg_.is_server ? kc : ks;
}

int Connection::io_read_exact(uint8_t* p, size_t n) {
  size_t got = 0;
  while (got < n) {
    int r = bio_->read(p + got, n - got);
    if (r <= 0) return ERR_IO;
    got += (size_t)r;
  }
  return OK;
}
int Connection::io_write(const std::vector<uint8_t>& v) {
  return bio_->write(v.data(), v.size()) < 0 ? ERR_IO : OK;
}
int Connection::send_record_plain(uint8_t type, const uint8_t* p, size_t n) {
  Writer w; w.u8(type); w.u16(MTL_VER); w.u16((uint16_t)n); w.raw(p, n);
  return io_write(w.b);
}
int Connection::send_encrypted(const std::vector<uint8_t>& payload, uint8_t inner, Keys& k) {
  uint8_t nonce[12]; memcpy(nonce, k.iv, 12);
  for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(k.seq >> (8 * i));
  std::vector<uint8_t> innerbuf = payload; innerbuf.push_back(inner);
  Writer hdr; hdr.u8(RT_APPDATA); hdr.u16(MTL_VER); hdr.u16((uint16_t)(innerbuf.size() + 16));
  std::vector<uint8_t> ct;
  aead_seal(k.key, nonce, hdr.b.data(), 5, innerbuf.data(), innerbuf.size(), ct);
  k.seq++;
  std::vector<uint8_t> out = hdr.b; out.insert(out.end(), ct.begin(), ct.end());
  return io_write(out);
}
int Connection::send_alert(uint8_t code) {
  uint8_t a[2] = { 2, code };
  if (send_app_.active) return send_encrypted({a, a + 2}, RT_ALERT, send_app_);
  if (send_hs_.active)  return send_encrypted({a, a + 2}, RT_ALERT, send_hs_);
  return send_record_plain(RT_ALERT, a, 2);
}
int Connection::fail(int code, uint8_t alert, const std::string& msg) {
  err_ = msg;
  if (!closed_) send_alert(alert);
  return code;
}
int Connection::recv_record(uint8_t& type, std::vector<uint8_t>& payload) {
  uint8_t hdr[5];
  if (io_read_exact(hdr, 5) != OK) return fail(ERR_IO, AL_UNEXPECTED, "connection closed mid-record");
  uint16_t ver = (uint16_t)((hdr[1] << 8) | hdr[2]);
  size_t len = ((size_t)hdr[3] << 8) | hdr[4];
  if (ver != MTL_VER || len > MAX_RECORD)
    return fail(ERR_PROTO, AL_DECODE, "bad record header");
  std::vector<uint8_t> body(len);
  if (io_read_exact(body.data(), len) != OK)
    return fail(ERR_IO, AL_UNEXPECTED, "connection closed mid-record");
  if (hdr[0] == RT_APPDATA) {
    Keys& k = recv_app_.active ? recv_app_ : recv_hs_;
    if (!k.active) return fail(ERR_PROTO, AL_UNEXPECTED, "encrypted record before keys");
    uint8_t nonce[12]; memcpy(nonce, k.iv, 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(k.seq >> (8 * i));
    std::vector<uint8_t> inner;
    if (!aead_open(k.key, nonce, hdr, 5, body.data(), body.size(), inner))
      return fail(ERR_CRYPTO, AL_DECRYPT, "record authentication failed");
    k.seq++;
    if (inner.empty()) return fail(ERR_PROTO, AL_DECODE, "empty inner plaintext");
    type = inner.back();
    payload.assign(inner.begin(), inner.end() - 1);
    return OK;
  }
  type = hdr[0];
  payload = body;
  return OK;
}
int Connection::next_hs_msg(uint8_t& type, std::vector<uint8_t>& body, std::vector<uint8_t>& raw) {
  for (;;) {
    if (hs_buf_.size() >= 4) {
      size_t need = 4 + (((size_t)hs_buf_[1] << 16) | ((size_t)hs_buf_[2] << 8) | hs_buf_[3]);
      if (need > MAX_RECORD) return fail(ERR_PROTO, AL_DECODE, "handshake message too large");
      if (hs_buf_.size() >= need) break;
    }
    uint8_t t; std::vector<uint8_t> p;
    if (recv_record(t, p) != OK) return ERR_IO;
    if (t == RT_HANDSHAKE) {
      hs_buf_.insert(hs_buf_.end(), p.begin(), p.end());
    } else if (t == RT_ALERT) {
      err_ = p.size() >= 2 ? ("peer alert, code " + std::to_string(p[1])) : "peer alert";
      return ERR_ALERT;
    } else {
      return fail(ERR_PROTO, AL_UNEXPECTED, "unexpected record during handshake");
    }
  }
  type = hs_buf_[0];
  size_t blen = ((size_t)hs_buf_[1] << 16) | ((size_t)hs_buf_[2] << 8) | hs_buf_[3];
  body.assign(hs_buf_.begin() + 4, hs_buf_.begin() + 4 + blen);
  raw.assign(hs_buf_.begin(), hs_buf_.begin() + 4 + blen);
  hs_buf_.erase(hs_buf_.begin(), hs_buf_.begin() + 4 + blen);
  return OK;
}

static std::vector<uint8_t> hs_frame(uint8_t type, const std::vector<uint8_t>& body) {
  Writer w; w.u8(type); w.u24((uint32_t)body.size()); w.raw(body.data(), body.size());
  return w.b;
}

int Connection::verify_cert(const std::vector<uint8_t>& blob, uint8_t out_pk[32]) {
  CertInfo ci;
  if (!parse_cert(blob, ci)) return ERR_CERT;
  int64_t now = (int64_t)time(nullptr);
  if (now < ci.not_before) return fail(ERR_CERT, AL_CERT_EXPIRED, "certificate not yet valid");
  if (now > ci.not_after)  return fail(ERR_CERT, AL_CERT_EXPIRED, "certificate expired");
  if (!cfg_.hostname.empty() && ci.subject != cfg_.hostname)
    return fail(ERR_CERT, AL_BAD_CERT, "certificate subject '" + ci.subject +
                "' != expected '" + cfg_.hostname + "'");
  for (auto& ca_blob : cfg_.trusted_certs) {
    CertInfo ca;
    if (!parse_cert(ca_blob, ca)) continue;
    if (ca.subject != ci.issuer) continue;
    if (ed25519_verify(ca.pubkey, ci.tbs.data(), ci.tbs.size(), ci.sig.data())) {
      memcpy(out_pk, ci.pubkey, 32);
      peer_subject_ = ci.subject;
      return OK;
    }
  }
  return fail(ERR_CERT, AL_UNKNOWN_CA, "certificate issuer not trusted");
}

int Connection::handshake() {
  return cfg_.is_server ? handshake_server() : handshake_client();
}

int Connection::handshake_client() {
  uint8_t my_random[32], sk[32], pk[32];
  if (!random_bytes(my_random, 32) || !random_bytes(sk, 32))
    return fail(ERR_CRYPTO, AL_HANDSHAKE_FAIL, "entropy failure");
  x25519_base(pk, sk);

  Writer ch;
  ch.u16(MTL_VER); ch.raw(my_random, 32); ch.raw(pk, 32);
  ch.u8(1); ch.u16(SUITE_CHACHA20_POLY1305_SHA256);
  ch.u8(cfg_.use_psk ? 1 : 0);
  if (cfg_.use_psk) ch.str8("minitls-psk");
  ch.vec16(std::vector<uint8_t>(cfg_.hostname.begin(), cfg_.hostname.end()));
  std::vector<uint8_t> raw = hs_frame(HS_CLIENT_HELLO, ch.b);
  transcript_.update(raw.data(), raw.size());
  if (send_record_plain(RT_HANDSHAKE, raw.data(), raw.size()) != OK)
    return fail(ERR_IO, AL_HANDSHAKE_FAIL, "write failed");

  uint8_t t; std::vector<uint8_t> body;
  if (next_hs_msg(t, body, raw) != OK) return ERR_IO;
  if (t != HS_SERVER_HELLO) return fail(ERR_PROTO, AL_UNEXPECTED, "expected ServerHello");
  transcript_.update(raw.data(), raw.size());
  {
    Reader r(body);
    if (r.u16() != MTL_VER) return fail(ERR_PROTO, AL_DECODE, "bad version");
    r.vec(32);                                  // server random
    uint8_t spk[32]; r.take(spk, 32);
    if (r.u16() != SUITE_CHACHA20_POLY1305_SHA256)
      return fail(ERR_PROTO, AL_HANDSHAKE_FAIL, "no common cipher suite");
    uint8_t pskflag = r.u8();
    if (!r.ok) return fail(ERR_PROTO, AL_DECODE, "truncated ServerHello");
    if ((pskflag != 0) != cfg_.use_psk)
      return fail(ERR_PROTO, AL_HANDSHAKE_FAIL, "PSK mode mismatch");
    uint8_t shared[32];
    x25519(shared, sk, spk);
    uint8_t zero_check = 0; for (int i = 0; i < 32; i++) zero_check |= shared[i];
    if (!zero_check) return fail(ERR_CRYPTO, AL_HANDSHAKE_FAIL, "degenerate ECDHE share");
    uint8_t h1[32]; Sha256 s = transcript_; s.final(h1);
    derive_handshake(shared, h1);
  }

  uint8_t peer_pk[32] = {0};
  bool got_cert = false, got_cv = false, got_fin = false;
  while (!got_fin) {
    if (next_hs_msg(t, body, raw) != OK) return ERR_IO;
    if (t == HS_CERTIFICATE) {
      if (cfg_.use_psk) return fail(ERR_PROTO, AL_UNEXPECTED, "certificate in PSK mode");
      Reader r(body);
      if (r.u8() < 1) return fail(ERR_PROTO, AL_DECODE, "empty certificate message");
      size_t clen = r.u24();
      std::vector<uint8_t> certblob = r.vec(clen);
      if (!r.ok) return fail(ERR_PROTO, AL_DECODE, "truncated certificate");
      if (verify_cert(certblob, peer_pk) != OK) return ERR_CERT;
      transcript_.update(raw.data(), raw.size());
      got_cert = true;
    } else if (t == HS_CERT_VERIFY) {
      if (cfg_.use_psk) return fail(ERR_PROTO, AL_UNEXPECTED, "cert verify in PSK mode");
      Reader r(body);
      if (r.u16() != 0x0807 || r.u16() != 64)
        return fail(ERR_PROTO, AL_DECODE, "bad CertificateVerify");
      std::vector<uint8_t> sig = r.vec(64);
      if (!r.ok) return fail(ERR_PROTO, AL_DECODE, "truncated CertificateVerify");
      uint8_t hc[32]; Sha256 s = transcript_; s.final(hc);
      std::vector<uint8_t> content(64, 0x20);
      const char* ctx = "Minitls 1.3 ServerVerify";
      content.insert(content.end(), ctx, ctx + strlen(ctx));
      content.push_back(0);
      content.insert(content.end(), hc, hc + 32);
      if (!ed25519_verify(peer_pk, content.data(), content.size(), sig.data()))
        return fail(ERR_CRYPTO, AL_DECRYPT, "CertificateVerify signature invalid");
      transcript_.update(raw.data(), raw.size());
      got_cv = true;
    } else if (t == HS_FINISHED) {
      uint8_t expect[32];
      uint8_t hd[32]; Sha256 s = transcript_; s.final(hd);
      hmac256(fin_s_, 32, hd, 32, expect);
      if (body.size() != 32 || memcmp(body.data(), expect, 32) != 0)
        return fail(ERR_CRYPTO, AL_DECRYPT, "server Finished mismatch");
      transcript_.update(raw.data(), raw.size());
      got_fin = true;
    } else {
      return fail(ERR_PROTO, AL_UNEXPECTED, "unexpected handshake message");
    }
  }
  if (!cfg_.use_psk && !(got_cert && got_cv))
    return fail(ERR_PROTO, AL_UNEXPECTED, "missing certificate messages");

  uint8_t h_sf[32]; Sha256 s2 = transcript_; s2.final(h_sf);
  derive_app(h_sf);

  uint8_t vd[32]; hmac256(fin_c_, 32, h_sf, 32, vd);
  std::vector<uint8_t> cfin = hs_frame(HS_FINISHED, std::vector<uint8_t>(vd, vd + 32));
  transcript_.update(cfin.data(), cfin.size());
  if (send_encrypted(cfin, RT_HANDSHAKE, send_hs_) != OK)
    return fail(ERR_IO, AL_HANDSHAKE_FAIL, "write failed");

  established_ = true;
  return OK;
}

int Connection::handshake_server() {
  uint8_t t; std::vector<uint8_t> body, raw;
  if (next_hs_msg(t, body, raw) != OK) return ERR_IO;
  if (t != HS_CLIENT_HELLO) return fail(ERR_PROTO, AL_UNEXPECTED, "expected ClientHello");
  transcript_.update(raw.data(), raw.size());

  uint8_t cpk[32]; bool client_psk = false;
  {
    Reader r(body);
    if (r.u16() != MTL_VER) return fail(ERR_PROTO, AL_DECODE, "bad version");
    r.vec(32);
    r.take(cpk, 32);
    int nsuites = r.u8(); bool ok_suite = false;
    for (int i = 0; i < nsuites; i++) if (r.u16() == SUITE_CHACHA20_POLY1305_SHA256) ok_suite = true;
    if (!ok_suite) return fail(ERR_PROTO, AL_HANDSHAKE_FAIL, "no common cipher suite");
    client_psk = r.u8() != 0;
    if (client_psk) r.vec(r.u8());              // PSK identity (accept anything)
    r.vec(r.u16());                               // SNI
    if (!r.ok) return fail(ERR_PROTO, AL_DECODE, "truncated ClientHello");
  }
  if (client_psk != cfg_.use_psk)
    return fail(ERR_PROTO, AL_HANDSHAKE_FAIL, "PSK mode mismatch");

  uint8_t my_random[32], sk[32], pk[32];
  if (!random_bytes(my_random, 32) || !random_bytes(sk, 32))
    return fail(ERR_CRYPTO, AL_HANDSHAKE_FAIL, "entropy failure");
  x25519_base(pk, sk);
  Writer sh;
  sh.u16(MTL_VER); sh.raw(my_random, 32); sh.raw(pk, 32);
  sh.u16(SUITE_CHACHA20_POLY1305_SHA256);
  sh.u8(cfg_.use_psk ? 1 : 0);
  raw = hs_frame(HS_SERVER_HELLO, sh.b);
  transcript_.update(raw.data(), raw.size());
  if (send_record_plain(RT_HANDSHAKE, raw.data(), raw.size()) != OK)
    return fail(ERR_IO, AL_HANDSHAKE_FAIL, "write failed");

  uint8_t shared[32];
  x25519(shared, sk, cpk);
  uint8_t zero_check = 0; for (int i = 0; i < 32; i++) zero_check |= shared[i];
  if (!zero_check) return fail(ERR_CRYPTO, AL_HANDSHAKE_FAIL, "degenerate ECDHE share");
  uint8_t h1[32]; { Sha256 s = transcript_; s.final(h1); }
  derive_handshake(shared, h1);

  std::vector<uint8_t> burst;                   // one encrypted record with 1..3 messages
  if (!cfg_.use_psk) {
    if (cfg_.cert.empty() || cfg_.key_seed.size() != 32)
      return fail(ERR_PROTO, AL_HANDSHAKE_FAIL, "server has no certificate/key configured");
    Writer cw; cw.u8(1); cw.u24((uint32_t)cfg_.cert.size()); cw.raw(cfg_.cert.data(), cfg_.cert.size());
    raw = hs_frame(HS_CERTIFICATE, cw.b);
    transcript_.update(raw.data(), raw.size());
    burst.insert(burst.end(), raw.begin(), raw.end());

    uint8_t hc[32]; { Sha256 s = transcript_; s.final(hc); }
    std::vector<uint8_t> content(64, 0x20);
    const char* ctx = "Minitls 1.3 ServerVerify";
    content.insert(content.end(), ctx, ctx + strlen(ctx));
    content.push_back(0);
    content.insert(content.end(), hc, hc + 32);
    uint8_t sig[64];
    ed25519_sign(cfg_.key_seed.data(), content.data(), content.size(), sig);
    Writer vw; vw.u16(0x0807); vw.u16(64); vw.raw(sig, 64);
    raw = hs_frame(HS_CERT_VERIFY, vw.b);
    transcript_.update(raw.data(), raw.size());
    burst.insert(burst.end(), raw.begin(), raw.end());
  }
  uint8_t vd[32], hd[32];
  { Sha256 s = transcript_; s.final(hd); }
  hmac256(fin_s_, 32, hd, 32, vd);
  raw = hs_frame(HS_FINISHED, std::vector<uint8_t>(vd, vd + 32));
  transcript_.update(raw.data(), raw.size());
  burst.insert(burst.end(), raw.begin(), raw.end());
  if (send_encrypted(burst, RT_HANDSHAKE, send_hs_) != OK)
    return fail(ERR_IO, AL_HANDSHAKE_FAIL, "write failed");

  uint8_t h_sf[32]; { Sha256 s = transcript_; s.final(h_sf); }
  derive_app(h_sf);
  // the client's Finished still comes under the client *handshake* key: switch our receive
  // side to the application key only after it (before, the server tried the app key -> always failed)
  Keys recv_app_later = recv_app_; recv_app_.active = false;

  if (next_hs_msg(t, body, raw) != OK) return ERR_IO;
  if (t != HS_FINISHED) return fail(ERR_PROTO, AL_UNEXPECTED, "expected client Finished");
  uint8_t expect[32]; hmac256(fin_c_, 32, h_sf, 32, expect);
  if (body.size() != 32 || memcmp(body.data(), expect, 32) != 0)
    return fail(ERR_CRYPTO, AL_DECRYPT, "client Finished mismatch");
  transcript_.update(raw.data(), raw.size());
  recv_app_ = recv_app_later;

  CertInfo ci;
  if (!cfg_.use_psk && parse_cert(cfg_.cert, ci)) peer_subject_ = ci.subject;
  established_ = true;
  return OK;
}

int Connection::write(const void* data, size_t n) {
  if (!established_) { err_ = "not established"; return ERR_PROTO; }
  const uint8_t* p = (const uint8_t*)data;
  while (n > 0) {
    size_t chunk = n < 16384 ? n : 16384;
    if (send_encrypted(std::vector<uint8_t>(p, p + chunk), RT_APPDATA, send_app_) != OK)
      return fail(ERR_IO, AL_CLOSE_NOTIFY, "write failed");
    p += chunk; n -= chunk;
  }
  return OK;
}
int Connection::read(void* buf, size_t cap) {
  if (!established_) { err_ = "not established"; return ERR_PROTO; }
  for (;;) {
    if (app_pos_ < app_buf_.size()) {
      size_t avail = app_buf_.size() - app_pos_;
      size_t k = avail < cap ? avail : cap;
      memcpy(buf, app_buf_.data() + app_pos_, k);
      app_pos_ += k;
      return (int)k;
    }
    app_buf_.clear(); app_pos_ = 0;
    uint8_t t; std::vector<uint8_t> p;
    if (recv_record(t, p) != OK) return ERR_IO;
    if (t == RT_APPDATA) { app_buf_ = p; }
    else if (t == RT_ALERT) {
      if (p.size() >= 2 && p[1] == AL_CLOSE_NOTIFY) { closed_ = true; return 0; }
      err_ = "peer alert"; return ERR_ALERT;
    }
    else return fail(ERR_PROTO, AL_UNEXPECTED, "unexpected post-handshake message");
  }
}
int Connection::close() {
  if (!closed_) { closed_ = true; if (established()) send_alert(AL_CLOSE_NOTIFY); }
  return OK;
}

// ===========================================================================
//  Section 16 — self-tests (RFC known-answer vectors + protocol round trips)
// ===========================================================================

static int g_pass = 0, g_fail = 0;
#define MTLS_CHECK(cond, name) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("  FAIL: %s\n", name); } \
  } while (0)
static bool hex_matches(const uint8_t* d, size_t n, const char* hex) {
  std::vector<uint8_t> e = hex2bin(hex);
  return e.size() == n && memcmp(e.data(), d, n) == 0;
}

static void selftest_crypto() {
  printf("[crypto] SHA-256 / HMAC / HKDF\n");
  { uint8_t d[32]; sha256("abc", 3, d);
    MTLS_CHECK(hex_matches(d, 32,
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc)"); }
  { uint8_t d[32];
    hmac256((const uint8_t*)"Jefe", 4, (const uint8_t*)"what do ya want for nothing?", 28, d);
    MTLS_CHECK(hex_matches(d, 32,
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "hmac-sha256 RFC4231 TC2"); }
  { // HKDF RFC 5869 TC1
    std::vector<uint8_t> ikm(22, 0x0b), salt = hex2bin("000102030405060708090a0b0c"),
                         info = hex2bin("f0f1f2f3f4f5f6f7f8f9");
    uint8_t prk[32], okm[42];
    hkdf_extract<Sha256>(salt.data(), salt.size(), ikm.data(), ikm.size(), prk);
    MTLS_CHECK(hex_matches(prk, 32,
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), "hkdf PRK");
    hkdf_expand<Sha256>(prk, 32, info.data(), info.size(), okm, 42);
    MTLS_CHECK(hex_matches(okm, 42,
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
      "hkdf OKM"); }

  printf("[crypto] ChaCha20 / Poly1305 / AEAD (RFC 8439)\n");
  { uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    uint8_t nonce[12] = {0,0,0,0x09, 0,0,0,0x4a, 0,0,0,0};   // RFC 8439 2.3.2 nonce
    uint8_t out[64];
    chacha20_block(key, 1, nonce, out);
    MTLS_CHECK(hex_matches(out, 64,
      "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"),
      "chacha20 block 2.3.2"); }
  { uint8_t key[32] = { 0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,
                        0x42,0xd5,0x06,0xa8,0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,
                        0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b };
    const char* msg = "Cryptographic Forum Research Group";
    Poly1305 p; p.init(key);
    p.update((const uint8_t*)msg, strlen(msg));
    uint8_t tag[16]; p.final(tag);
    MTLS_CHECK(hex_matches(tag, 16, "a8061dc1305136c6c22b8baf0c0127a9"), "poly1305 2.5.2"); }
  { uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x80 + i);
    uint8_t nonce[12] = {0x07,0,0,0, 0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47};
    const char* pt = "Ladies and Gentlemen of the class of '99: If I could offer you "
                     "only one tip for the future, sunscreen would be it.";
    std::vector<uint8_t> aad = hex2bin("50515253c0c1c2c3c4c5c6c7");
    std::vector<uint8_t> ct;
    aead_seal(key, nonce, aad.data(), aad.size(), (const uint8_t*)pt, strlen(pt), ct);
    MTLS_CHECK(hex_matches(ct.data(), ct.size(),
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116"
      "1ae10b594f09e26a7e902ecbd0600691"), "aead seal 2.8.2");
    std::vector<uint8_t> rt;
    MTLS_CHECK(aead_open(key, nonce, aad.data(), aad.size(), ct.data(), ct.size(), rt)
               && rt.size() == strlen(pt) && memcmp(rt.data(), pt, rt.size()) == 0,
               "aead open 2.8.2");
    ct[3] ^= 1;
    MTLS_CHECK(!aead_open(key, nonce, aad.data(), aad.size(), ct.data(), ct.size(), rt),
               "aead rejects tampering"); }

  printf("[crypto] X25519 (RFC 7748)\n");
  { std::vector<uint8_t> k = hex2bin(
      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    std::vector<uint8_t> u = hex2bin(
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    uint8_t out[32]; x25519(out, k.data(), u.data());
    MTLS_CHECK(hex_matches(out, 32,
      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), "x25519 vec1");
    k = hex2bin("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    u = hex2bin("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    x25519(out, k.data(), u.data());
    MTLS_CHECK(hex_matches(out, 32,
      "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"), "x25519 vec2"); }

  printf("[crypto] Ed25519 (RFC 8032)\n");
  { std::vector<uint8_t> seed = hex2bin(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    uint8_t pk[32], sig[64];
    ed25519_keypair(seed.data(), pk);
    MTLS_CHECK(hex_matches(pk, 32,
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), "ed25519 pk 1");
    ed25519_sign(seed.data(), nullptr, 0, sig);
    MTLS_CHECK(hex_matches(sig, 64,
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
      "ed25519 sig 1");
    MTLS_CHECK(ed25519_verify(pk, nullptr, 0, sig), "ed25519 verify 1");
    sig[0] ^= 1;
    MTLS_CHECK(!ed25519_verify(pk, nullptr, 0, sig), "ed25519 reject tampered");
    sig[0] ^= 1;
    seed = hex2bin("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    uint8_t msg = 0x72;
    ed25519_keypair(seed.data(), pk);
    MTLS_CHECK(hex_matches(pk, 32,
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), "ed25519 pk 2");
    ed25519_sign(seed.data(), &msg, 1, sig);
    MTLS_CHECK(hex_matches(sig, 64,
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
      "ed25519 sig 2"); }
}

struct CertBundle {
  std::vector<uint8_t> ca_seed, ca_cert, srv_seed, srv_cert;
};
static CertBundle make_bundle() {
  CertBundle b;
  b.ca_seed.resize(32); b.srv_seed.resize(32);
  random_bytes(b.ca_seed.data(), 32); random_bytes(b.srv_seed.data(), 32);
  uint8_t ca_pk[32], srv_pk[32];
  ed25519_keypair(b.ca_seed.data(), ca_pk);
  ed25519_keypair(b.srv_seed.data(), srv_pk);
  b.ca_cert  = make_cert("Minitls Test CA", ca_pk, "Minitls Test CA", b.ca_seed.data());
  b.srv_cert = make_cert("localhost", srv_pk, "Minitls Test CA", b.ca_seed.data());
  return b;
}

static bool protocol_roundtrip(bool psk, bool wrong_ca, std::string& err) {
  CertBundle b = make_bundle();
  auto ends = pipe_pair();
  Config scfg; scfg.is_server = true; scfg.use_psk = psk; scfg.psk = "s3cret";
  scfg.cert = b.srv_cert; scfg.key_seed = b.srv_seed;
  Config ccfg; ccfg.use_psk = psk; ccfg.psk = "s3cret"; ccfg.hostname = "localhost";
  if (psk) ccfg.hostname.clear();
  ccfg.trusted_certs.push_back(wrong_ca ? make_bundle().ca_cert : b.ca_cert);

  bool srv_ok = false; std::string srv_err;
  std::thread srv([&] {
    Connection c(ends.first, scfg);
    if (c.handshake() != OK) { srv_err = c.error(); return; }
    uint8_t buf[256];
    int n = c.read(buf, sizeof buf);
    if (n <= 0) { srv_err = "server read failed: " + c.error(); return; }
    std::string reply = "echo:" + std::string((char*)buf, (size_t)n);
    if (c.write(reply.data(), reply.size()) != OK) { srv_err = c.error(); return; }
    c.close();
    srv_ok = true;
  });
  Connection client(ends.second, ccfg);
  bool cli_ok = false;
  if (client.handshake() == OK) {
    const char* msg = "ping-over-minitls";
    if (client.write(msg, strlen(msg)) == OK) {
      uint8_t buf[256]; std::string got;
      while (got.size() < strlen(msg) + 5) {
        int n = client.read(buf, sizeof buf);
        if (n <= 0) break;
        got.append((char*)buf, (size_t)n);
      }
      cli_ok = got == "echo:ping-over-minitls";
      if (!cli_ok) err = "bad echo payload";
    } else err = client.error();
    client.close();
  } else {
    err = client.error();
  }
  srv.join();
  if (wrong_ca) {
    // client MUST have failed with a certificate error; server sees the alert
    return !cli_ok;
  }
  if (!(cli_ok && srv_ok)) { if (err.empty()) err = srv_err; return false; }
  return true;
}

static void selftest_protocol() {
  printf("[protocol] certificate handshake over pipe\n");
  { std::string e; bool ok = protocol_roundtrip(false, false, e);
    MTLS_CHECK(ok, ("cert handshake roundtrip " + e).c_str()); }
  printf("[protocol] PSK handshake over pipe\n");
  { std::string e; bool ok = protocol_roundtrip(true, false, e);
    MTLS_CHECK(ok, ("psk handshake roundtrip " + e).c_str()); }
  printf("[protocol] untrusted CA must be rejected\n");
  { std::string e; bool ok = protocol_roundtrip(false, true, e);
    MTLS_CHECK(ok, "wrong-ca rejection"); }
}

static int selftest() {
  printf("== minitls self-test ==\n");
  selftest_crypto();
  selftest_protocol();
  printf("== %d passed, %d failed ==\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}

} // namespace minitls

// ===========================================================================
//  Section 17 — demo, TCP client/server, CLI
// ===========================================================================

using namespace minitls;

static bool save_file(const char* path, const std::vector<uint8_t>& v) {
  FILE* f = fopen(path, "wb");
  if (!f) return false;
  size_t w = fwrite(v.data(), 1, v.size(), f);
  fclose(f);
  return w == v.size();
}
static bool load_file(const char* path, std::vector<uint8_t>& v) {
  FILE* f = fopen(path, "rb");
  if (!f) return false;
  fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  v.resize((size_t)n);
  size_t r = fread(v.data(), 1, v.size(), f);
  fclose(f);
  return r == v.size();
}
static bool ensure_files(CertBundle& b) {
  if (load_file("minitls_ca.bin", b.ca_cert) &&
      load_file("minitls_srv.bin", b.srv_cert) &&
      load_file("minitls_srv.key", b.srv_seed)) return true;
  printf("[files] generating CA + server certificate...\n");
  b = make_bundle();
  return save_file("minitls_ca.bin", b.ca_cert) &&
         save_file("minitls_srv.bin", b.srv_cert) &&
         save_file("minitls_srv.key", b.srv_seed);
}

static void serve_connection(std::shared_ptr<BIO> bio, const Config& scfg) {
  Connection c(bio, scfg);
  if (c.handshake() != OK) { printf("  server handshake failed: %s\n", c.error().c_str()); return; }
  printf("  server: handshake OK (peer subject: %s)\n",
         c.peer_subject().empty() ? "(psk)" : c.peer_subject().c_str());
  uint8_t buf[4096]; std::string got;
  while (got.find('\n') == std::string::npos) {
    int n = c.read(buf, sizeof buf);
    if (n <= 0) break;
    got.append((char*)buf, (size_t)n);
  }
  printf("  server received: %s", got.c_str());
  std::string reply = "Minitls/1.0 200 OK\nYou said: " + got;
  c.write(reply.data(), reply.size());
  c.close();
}
static int run_server(uint16_t port, const char* bind_addr) {
  CertBundle b;
  if (!ensure_files(b)) { printf("cannot create cert files\n"); return 1; }
  Config scfg; scfg.is_server = true; scfg.cert = b.srv_cert; scfg.key_seed = b.srv_seed;
  sock_t l = tcp_listen(port, &port, bind_addr);
  if (l == BAD_SOCK) { printf("bind failed (%s:%u)\n", bind_addr, port); return 1; }
  printf("minitls server listening on %s:%u (Ctrl-C to stop)\n", bind_addr, port);
  for (;;) {
    sock_t s = accept(l, nullptr, nullptr);
    if (s == BAD_SOCK) continue;
    serve_connection(std::make_shared<SocketBIO>(s), scfg);
  }
}
static int run_client(const char* host, uint16_t port, const char* expect_name) {
  CertBundle b;
  if (!load_file("minitls_ca.bin", b.ca_cert)) {
    printf("missing minitls_ca.bin (run --server once to generate)\n"); return 1;
  }
  sock_t s = tcp_connect(host, port);
  if (s == BAD_SOCK) { printf("connect failed\n"); return 1; }
  // the name the certificate must carry: given, else the host - but a loopback IP means "localhost"
  // (before, --client 127.0.0.1 always failed: the generated certificate is for "localhost")
  std::string name = expect_name ? expect_name : host;
  if (!expect_name && (name == "127.0.0.1" || name == "::1")) name = "localhost";
  Config ccfg; ccfg.hostname = name; ccfg.trusted_certs.push_back(b.ca_cert);
  Connection c(std::make_shared<SocketBIO>(s), ccfg);
  if (c.handshake() != OK) { printf("handshake failed: %s\n", c.error().c_str()); return 1; }
  printf("client: handshake OK, server subject = %s\n", c.peer_subject().c_str());
  std::string msg = "Hello from the minitls client!\n";
  if (c.write(msg.data(), msg.size()) != OK) { printf("write failed: %s\n", c.error().c_str()); return 1; }
  uint8_t buf[4096]; std::string got; int n;
  while ((n = c.read(buf, sizeof buf)) > 0) got.append((char*)buf, (size_t)n);
  printf("client received:\n%s", got.c_str());
  if (n < 0) { printf("read failed: %s\n", c.error().c_str()); return 1; }   // (was ignored)
  c.close();
  return 0;
}

static int run_demo() {
  printf("\n== demo: in-process TLS loopback over real TCP ==\n");
  CertBundle b = make_bundle();
  uint16_t port = 0;
  sock_t listener = tcp_listen(0, &port);
  if (listener == BAD_SOCK) { printf("cannot bind loopback socket\n"); return 1; }
  Config scfg; scfg.is_server = true; scfg.cert = b.srv_cert; scfg.key_seed = b.srv_seed;
  std::thread srv([&] {
    sock_t s = accept(listener, nullptr, nullptr);
    if (s != BAD_SOCK) serve_connection(std::make_shared<SocketBIO>(s), scfg);
    sock_close(listener);
  });
  sock_t s = tcp_connect("127.0.0.1", port);
  if (s == BAD_SOCK) { printf("connect failed\n"); srv.join(); return 1; }
  Config ccfg; ccfg.hostname = "localhost"; ccfg.trusted_certs.push_back(b.ca_cert);
  Connection c(std::make_shared<SocketBIO>(s), ccfg);
  if (c.handshake() != OK) { printf("client handshake failed: %s\n", c.error().c_str()); srv.join(); return 1; }
  printf("client: handshake OK (X25519 -> HKDF-SHA256 -> ChaCha20-Poly1305)\n");
  printf("client: server subject = %s\n", c.peer_subject().c_str());
  std::string msg = "GET /hello HTTP/1.0\n\n";
  c.write(msg.data(), msg.size());
  uint8_t buf[4096]; std::string got;
  for (;;) {
    int n = c.read(buf, sizeof buf);
    if (n <= 0) break;
    got.append((char*)buf, (size_t)n);
  }
  printf("client received:\n%s", got.c_str());
  c.close();
  srv.join();
  printf("demo complete.\n");
  return 0;
}

int main(int argc, char** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);            // show progress at once, also when output goes to a log file
  std::string mode = argc > 1 ? argv[1] : "--demo";
  if (mode == "--selftest") return selftest();
  if (mode == "--server")
    return run_server(argc > 2 ? (uint16_t)atoi(argv[2]) : 4433, argc > 3 ? argv[3] : "127.0.0.1");
  if (mode == "--client")
    return run_client(argc > 2 ? argv[2] : "127.0.0.1", argc > 3 ? (uint16_t)atoi(argv[3]) : 4433,
                      argc > 4 ? argv[4] : nullptr);
  if (mode == "--demo" || mode == "--all") {
    int rc = selftest();
    if (rc != 0) { printf("self-test FAILED — aborting demo\n"); return rc; }
    return run_demo();
  }
  printf("usage: minitls [--demo | --selftest | --server [port] [bind address, 0.0.0.0 = all]\n"
         "                | --client [host] [port] [certificate name]]\n");
  return 0;
}