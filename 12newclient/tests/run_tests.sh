#!/bin/bash
# run_tests.sh [extra CFLAGS...] : builds test_lib, starts 6 local OpenSSL TLS 1.2 test servers, runs local + online tests
# e.g.  ./run_tests.sh                     normal build
#       ./run_tests.sh -fsanitize=address,undefined -g    with memory/UB checks (leaks are reported at exit)
set -u
cd "$(dirname "$0")"
W=$(mktemp -d); trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$W"' EXIT
PIDS=""
./make_test_certs.sh "$W/certs" >/dev/null || { echo "could not make test certificates"; exit 1; }
cc -O1 -Wall -o "$W/test_lib" test_lib.c -lpthread "$@" || exit 1
freeport(){ while :; do p=$((20000 + RANDOM % 30000)); (ss -ltn 2>/dev/null || netstat -ltn) | grep -q ":$p " || { echo $p; return; }; done; }
PORTS=""
for n in good_ec good_rsa good_p384 wronghost expired untrusted; do
  p=$(freeport)
  openssl s_server -quiet -tls1_2 -www -accept $p -cert "$W/certs/$n.pem" -key "$W/certs/$n.key" >/dev/null 2>&1 &
  PIDS="$PIDS $!"; PORTS="$PORTS $p"
done
sleep 1
echo "== local tests (test CA, local OpenSSL servers)"; "$W/test_lib" local "$W/certs" $PORTS; r1=$?
if [ -n "${LOCAL_ONLY:-}" ]; then r2=0; else
echo; echo "== online tests (system CA bundle, real websites)"; "$W/test_lib" online; r2=$?
fi
[ $r1 -eq 0 ] && [ $r2 -eq 0 ]
