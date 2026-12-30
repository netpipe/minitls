/* tls12demo.c - the minitls 1.2 command-line HTTPS client, now built on minitls12.h
 *   cc -O2 -o tls12demo tls12demo.c
 *   ./tls12demo https://example.com/ [-o out.bin] [-c cafile.pem] [-k] [-t secs] [-v]
 */
#define MINITLS12_IMPLEMENTATION
#include "minitls12.h"

int main(int argc, char **argv){
  const char *url = NULL, *outf = NULL, *cafile = NULL;
  mtls_opts o = {0, 20};
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-k")) o.insecure = 1;
    else if (!strcmp(argv[i], "-v")) mtls_set_log(stderr);
    else if (!strcmp(argv[i], "-o") && i + 1 < argc) outf = argv[++i];
    else if (!strcmp(argv[i], "-c") && i + 1 < argc) cafile = argv[++i];
    else if (!strcmp(argv[i], "-t") && i + 1 < argc) o.timeout_s = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      fprintf(stderr,
        "usage: %s https://host[:port][/path] [-o file] [-c cafile.pem] [-k] [-t secs] [-v]\n"
        "  -o file   write body to file instead of stdout\n"
        "  -c file   CA bundle to validate against (default: system bundle)\n"
        "  -k        skip certificate validation (insecure)\n"
        "  -t secs   socket timeout (default 20)\n"
        "  -v        show the handshake log\n", argv[0]);
      return 0;
    }
    else if (argv[i][0] == '-' && argv[i][1]) { fprintf(stderr, "unknown option '%s' (try -h)\n", argv[i]); return 2; }
    else url = argv[i];
  }
  if (!url) { fprintf(stderr, "no URL given (try -h)\n"); return 2; }
  char err[256];
  if (!o.insecure && mtls_init(cafile, err, sizeof err) < 0) { fprintf(stderr, "!! %s\n", err); return 1; }
  FILE *out = stdout;
  if (outf && !(out = fopen(outf, "wb"))) { fprintf(stderr, "!! cannot open %s\n", outf); return 1; }
  int status = mtls_https_get(url, out, &o, err, sizeof err);
  if (outf) fclose(out);
  if (status < 0) { fprintf(stderr, "!! %s\n", err); return 1; }
  if (status >= 400) fprintf(stderr, "server returned HTTP %d\n", status);
  return 0;
}
