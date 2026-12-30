/* test_lib.c - tests for minitls12.h
 *   ./test_lib local <certs dir> <port ec> <port rsa> <port p384> <port wronghost> <port expired> <port untrusted>
 *   ./test_lib online
 * (run_tests.sh starts the local OpenSSL test servers and runs both)                                       */
#define MINITLS12_IMPLEMENTATION
#include "../minitls12.h"
#include <pthread.h>

static int fails = 0, passes = 0, skips = 0;
static void check(const char *name, int ok, const char *info){
  printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, (!ok && info && *info) ? "  [" : "", (!ok && info && *info) ? info : "");
  if (!ok && info && *info) printf("]\n");
  if (ok) passes++; else fails++;
}
static int contains(const char *h, const char *n){ return h && n && strstr(h, n) != NULL; }

/* GET into memory */
static int get(const char *url, const mtls_opts *o, char *err, size_t el, size_t *bytes, char *head, size_t hl){
  char *buf = NULL; size_t len = 0;
  FILE *f = open_memstream(&buf, &len);
  int st = mtls_https_get(url, f, o, err, el);
  fclose(f);
  if (bytes) *bytes = len;
  if (head && hl) { size_t n = len < hl - 1 ? len : hl - 1; memcpy(head, buf ? buf : "", n); head[n] = 0; }
  free(buf);
  return st;
}

/* low-level API: GET / over a connection, read until the peer closes */
static int raw_get(const char *host, int port, const mtls_opts *o, char *out, size_t cap, char *err, size_t el){
  mtls_conn *c = mtls_connect(host, port, o, err, el);
  if (!c) return -1;
  char req[512];
  int n = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: minitls-test\r\n\r\n", host);
  if (mtls_write(c, req, (size_t)n) != n) { snprintf(err, el, "write: %s", mtls_error(c)); mtls_close(c); return -1; }
  size_t got = 0; long r;
  while ((r = mtls_read(c, out + got, cap - 1 - got)) > 0) { got += (size_t)r; if (got >= cap - 1) break; }
  out[got] = 0;
  if (r < 0) snprintf(err, el, "read: %s", mtls_error(c));
  mtls_close(c);
  return r < 0 ? -1 : (int)got;
}

/* ---------------------------------------------------------------- threads */
typedef struct { const char *urls[3]; int rounds; int ok; char err[256]; } job_t;
static void *worker(void *arg){
  job_t *j = (job_t *)arg;
  for (int i = 0; i < j->rounds; i++) {
    char err[256]; size_t b = 0;
    int st = get(j->urls[i % 3], NULL, err, sizeof err, &b, NULL, 0);
    if (st == 200 && b > 0) j->ok++; else snprintf(j->err, sizeof j->err, "%s -> %d %s", j->urls[i % 3], st, err);
  }
  return NULL;
}

static int local_tests(int argc, char **argv){
  if (argc < 9) { fprintf(stderr, "usage: local <certs> 6 ports\n"); return 2; }
  const char *dir = argv[2];
  int p_ec = atoi(argv[3]), p_rsa = atoi(argv[4]), p_384 = atoi(argv[5]), p_wh = atoi(argv[6]), p_exp = atoi(argv[7]), p_ut = atoi(argv[8]);
  char err[256], url[256], ca[512], head[4096]; size_t b;

  int n = mtls_init("/nonexistent/ca.pem", err, sizeof err);
  check("init with a missing CA file returns an error (no exit)", n < 0 && contains(err, "cannot open"), err);
  mtls_conn *c0 = mtls_connect("localhost", p_ec, NULL, err, sizeof err);
  check("connect before any roots are loaded is refused with a clear message", c0 == NULL && contains(err, "mtls_init"), err);
  snprintf(ca, sizeof ca, "%s/ca.pem", dir);
  n = mtls_init(ca, err, sizeof err);
  check("init with the test CA loads 1 root", n == 1, err);

  snprintf(url, sizeof url, "https://localhost:%d/", p_ec);
  int st = get(url, NULL, err, sizeof err, &b, head, sizeof head);
  check("GET via an ECDSA P-256 server cert: HTTP 200", st == 200 && b > 0, err);
  snprintf(url, sizeof url, "https://localhost:%d/", p_rsa);
  st = get(url, NULL, err, sizeof err, &b, NULL, 0);
  check("GET via an RSA-2048 server cert: HTTP 200", st == 200 && b > 0, err);
  snprintf(url, sizeof url, "https://localhost:%d/", p_384);
  st = get(url, NULL, err, sizeof err, &b, NULL, 0);
  check("GET via an ECDSA P-384 server cert: HTTP 200", st == 200 && b > 0, err);

  static char body[65536];
  int got = raw_get("localhost", p_ec, NULL, body, sizeof body, err, sizeof err);
  check("low-level connect/write/read/close: a full HTTP response", got > 0 && contains(body, "200 ok"), err);
  { mtls_conn *c = mtls_connect("localhost", p_ec, NULL, err, sizeof err);
    check("mtls_cipher names the negotiated suite", c && contains(mtls_cipher(c), "TLS_ECDHE_"), mtls_cipher(c));
    mtls_close(c); }

  snprintf(url, sizeof url, "https://localhost:%d/", p_wh);
  st = get(url, NULL, err, sizeof err, NULL, NULL, 0);
  check("certificate for another host name: refused", st < 0 && contains(err, "does not match"), err);
  snprintf(url, sizeof url, "https://localhost:%d/", p_exp);
  st = get(url, NULL, err, sizeof err, NULL, NULL, 0);
  check("expired certificate: refused", st < 0 && contains(err, "expired"), err);
  snprintf(url, sizeof url, "https://localhost:%d/", p_ut);
  st = get(url, NULL, err, sizeof err, NULL, NULL, 0);
  check("certificate from an untrusted CA: refused", st < 0 && (contains(err, "issuer") || contains(err, "chain") || contains(err, "trust")), err);
  { mtls_opts o = {1, 10};
    st = get(url, &o, err, sizeof err, NULL, NULL, 0);
    check("the same with insecure=1: accepted (testing switch works)", st == 200, err); }

  st = get("https://localhost:1/", NULL, err, sizeof err, NULL, NULL, 0);
  check("closed port: error, no exit", st < 0 && contains(err, "cannot connect"), err);
  st = get("https://no-such-host.invalid/", NULL, err, sizeof err, NULL, NULL, 0);
  check("unknown host: error, no exit", st < 0 && contains(err, "getaddrinfo"), err);
  st = get("http://example.com/", NULL, err, sizeof err, NULL, NULL, 0);
  check("plain http URL: error, no exit", st < 0 && contains(err, "plain http"), err);
  { char tmp[16];
    check("read/write on a NULL connection: -1, no crash", mtls_read(NULL, tmp, sizeof tmp) == -1 && mtls_write(NULL, "x", 1) == -1, "");
    mtls_close(NULL); check("close(NULL) is harmless", 1, ""); }

  int ok = 0;
  snprintf(url, sizeof url, "https://localhost:%d/", p_ec);
  for (int i = 0; i < 25; i++) { if (get(url, NULL, err, sizeof err, &b, NULL, 0) == 200) ok++; }
  check("25 connections in a row, all 200 (no state left over between connections)", ok == 25, err);

  job_t jobs[6]; pthread_t th[6];
  char u1[128], u2[128], u3[128];
  snprintf(u1, sizeof u1, "https://localhost:%d/", p_ec); snprintf(u2, sizeof u2, "https://localhost:%d/", p_rsa); snprintf(u3, sizeof u3, "https://localhost:%d/", p_384);
  for (int i = 0; i < 6; i++) { memset(&jobs[i], 0, sizeof jobs[i]); jobs[i].urls[0] = u1; jobs[i].urls[1] = u2; jobs[i].urls[2] = u3; jobs[i].rounds = 6; pthread_create(&th[i], NULL, worker, &jobs[i]); }
  int tot = 0; char terr[256] = "";
  for (int i = 0; i < 6; i++) { pthread_join(th[i], NULL); tot += jobs[i].ok; if (jobs[i].err[0]) snprintf(terr, sizeof terr, "%s", jobs[i].err); }
  check("6 threads x 6 GETs at the same time (EC/RSA/P-384 mixed): all 200", tot == 36, terr);
  /* errors in threads do not affect the others */
  return 0;
}

static int online_tests(void){
  char err[256], head[4096]; size_t b;
  int n = mtls_init(NULL, err, sizeof err);
  check("init with the system CA bundle", n > 50, err);
  const char *sites[] = {"https://example.com/", "https://www.google.com/", "https://github.com/", "https://www.wikipedia.org/",
                         "https://www.cloudflare.com/", "https://api.github.com/zen", NULL};
  for (int i = 0; sites[i]; i++) {
    int st = get(sites[i], NULL, err, sizeof err, &b, NULL, 0);
    char name[160]; snprintf(name, sizeof name, "real site %s: HTTP 200 (%zu bytes)", sites[i], b);
    check(name, st == 200 && b > 10, err);
  }
  static char body[200000];
  int got = raw_get("example.com", 443, NULL, body, sizeof body, err, sizeof err);
  check("low-level API on example.com: the real page", got > 0 && contains(body, "Example Domain"), err);
  /* a public bad certificate; badssl.com's test servers sometimes drop the connection (see the step 1 report) */
  int seen = 0;
  for (int t = 0; t < 4 && !seen; t++) {
    int st = get("https://expired.badssl.com/", NULL, err, sizeof err, NULL, NULL, 0);
    if (st < 0 && contains(err, "expired")) seen = 1;
    else if (st >= 0) { check("expired.badssl.com refused", 0, "it was accepted!"); seen = -1; }
  }
  if (seen == 1) check("expired.badssl.com: refused as expired", 1, "");
  else if (seen == 0) { printf("SKIP expired.badssl.com (server dropped the connection 4 times: %s)\n", err); skips++; }
  (void)head;
  return 0;
}

int main(int argc, char **argv){
  if (argc >= 2 && !strcmp(argv[1], "local")) local_tests(argc, argv);
  else if (argc >= 2 && !strcmp(argv[1], "online")) online_tests();
  else { fprintf(stderr, "usage: test_lib local <certs> <6 ports> | online\n"); return 2; }
  printf("\n%d passed, %d failed%s\n", passes, fails, skips ? ", some skipped (see SKIP lines)" : "");
  return fails ? 1 : 0;
}
