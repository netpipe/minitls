/* tls12server.c - a small HTTPS server on minitls12.h (one thread per connection)
 *   cc -O2 -o tls12server tls12server.c -lpthread
 *   ./tls12server cert.pem key.pem [-p 8443] [-n max_connections] [-v]
 *   GET  /      -> a short text page naming the cipher suite
 *   POST /echo  -> sends the request body back (handy for testing)
 */
#define MINITLS12_IMPLEMENTATION
#include "minitls12.h"
#include <pthread.h>

static mtls_server *srv;

static void send_all(mtls_conn *c, const char *p, size_t n){ if (mtls_write(c, p, n) != (long)n) { /* client gone */ } }

static void *serve(void *arg){
  mtls_conn *c = (mtls_conn *)arg;
  char head[8192]; size_t hl = 0; char *end = NULL;
  while (hl < sizeof head - 1) {                      /* read the request head */
    long r = mtls_read(c, head + hl, sizeof head - 1 - hl);
    if (r <= 0) { mtls_close(c); return NULL; }
    hl += (size_t)r; head[hl] = 0;
    if ((end = strstr(head, "\r\n\r\n"))) break;
  }
  if (!end) { send_all(c, "HTTP/1.1 431 Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", 66); mtls_close(c); return NULL; }
  size_t blen = 0; const char *cl = strstr(head, "\r\nContent-Length:");
  if (!cl) cl = strstr(head, "\r\ncontent-length:");
  if (cl) blen = (size_t)strtoul(cl + 17, NULL, 10);
  char resp[512];
  if (!strncmp(head, "POST /echo ", 11)) {
    if (blen > (64u << 20)) blen = 0;
    char *body = (char *)malloc(blen ? blen : 1); size_t got = hl - (size_t)(end + 4 - head);
    if (got > blen) got = blen;
    memcpy(body, end + 4, got);
    while (got < blen) { long r = mtls_read(c, body + got, blen - got); if (r <= 0) break; got += (size_t)r; }
    int n = snprintf(resp, sizeof resp, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", got);
    send_all(c, resp, (size_t)n); send_all(c, body, got);
    free(body);
  } else {
    char page[256];
    int pl = snprintf(page, sizeof page, "Hello from minitls 1.2\ncipher: %s\n", mtls_cipher(c));
    int n = snprintf(resp, sizeof resp, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", pl);
    send_all(c, resp, (size_t)n); send_all(c, page, (size_t)pl);
  }
  mtls_close(c);
  return NULL;
}

int main(int argc, char **argv){
  const char *cert = NULL, *key = NULL; int port = 8443, maxconn = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-p") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-n") && i + 1 < argc) maxconn = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-v")) mtls_set_log(stderr);
    else if (!cert) cert = argv[i]; else if (!key) key = argv[i];
  }
  if (!cert || !key) { fprintf(stderr, "usage: %s cert.pem key.pem [-p port] [-n max_connections] [-v]\n", argv[0]); return 2; }
  char err[256];
  srv = mtls_server_new(cert, key, err, sizeof err);
  if (!srv) { fprintf(stderr, "!! %s\n", err); return 1; }
  int lfd = mtls_listen(port, err, sizeof err);
  if (lfd < 0) { fprintf(stderr, "!! %s\n", err); mtls_server_free(srv); return 1; }
  fprintf(stderr, "listening on port %d\n", port);
  pthread_t th[64]; int nth = 0;                       /* with -n: join the threads at the end (clean exit) */
  for (int done = 0; !maxconn || done < maxconn; done++) {
    mtls_conn *c = mtls_accept(srv, lfd, NULL, err, sizeof err);
    if (!c) { fprintf(stderr, "handshake failed: %s\n", err); continue; }
    pthread_t t;
    if (pthread_create(&t, NULL, serve, c)) { mtls_close(c); continue; }
    if (maxconn && nth < 64) th[nth++] = t; else pthread_detach(t);
  }
  for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
  close(lfd); mtls_server_free(srv);
  return 0;
}
