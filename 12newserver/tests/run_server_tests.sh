#!/bin/bash
# run_server_tests.sh [extra CFLAGS...] : tests tls12server (minitls12.h server side) with curl, openssl s_client
# and the minitls client.  e.g. ./run_server_tests.sh -fsanitize=address,undefined -g
set -u
cd "$(dirname "$0")"
W=$(mktemp -d); PIDS=""
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$W"' EXIT
PASS=0; FAIL=0
ok(){ echo "PASS $1"; PASS=$((PASS+1)); }
bad(){ echo "FAIL $1${2:+  [$2]}"; FAIL=$((FAIL+1)); }
t(){ if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }
./make_test_certs.sh "$W/c" >/dev/null || { echo "could not make test certificates"; exit 1; }
C=$W/c
cc -O1 -Wall -o "$W/srv" ../tls12server.c -lpthread "$@" 2>/dev/null || { cc -O1 -o "$W/srv" ../tls12server.c -lpthread "$@"; exit 1; }
cc -O1 -Wall -o "$W/cli" ../tls12demo.c "$@" 2>/dev/null || exit 1
openssl ec -in $C/good_ec.key -out $C/good_ec_sec1.key 2>/dev/null           # "EC PRIVATE KEY" form
openssl pkcs8 -topk8 -in $C/good_ec.key -out $C/enc.key -passout pass:x 2>/dev/null
cat $C/good_ec.pem $C/ca.pem > $C/chain.pem
freeport(){ while :; do p=$((20000 + RANDOM % 30000)); ss -ltn | grep -q ":$p " || { echo $p; return; }; done; }
start(){ # name cert key nconn -> sets PORT
  PORT=$(freeport); "$W/srv" "$2" "$3" -p $PORT -n "$4" > "$W/$1.log" 2>&1 & SPID=$!; PIDS="$PIDS $SPID"
  for i in 1 2 3 4 5 6 7 8 9 10; do grep -q listening "$W/$1.log" && return; sleep 0.3; done; }
finish(){ # name : the server must exit by itself (all connections used) with no sanitizer report
  for i in $(seq 1 40); do kill -0 $SPID 2>/dev/null || break; sleep 0.25; done
  if kill -0 $SPID 2>/dev/null; then kill $SPID; bad "$1: server finished on its own" "still running"; return; fi
  wait $SPID; rc=$?
  [ $rc -eq 0 ] || { bad "$1: server exit code" "rc=$rc"; return; }
  if grep -qE "AddressSanitizer|LeakSanitizer|runtime error" "$W/$1.log"; then bad "$1: no memory/UB errors" "$(grep -m1 -E 'Sanitizer|runtime error' $W/$1.log)"
  else ok "$1: server exited cleanly (rc=$rc), no memory/UB errors"; fi; }
CURL="curl -s --tlsv1.2 --tls-max 1.2 --cacert $C/ca.pem"
SC(){ timeout 8 openssl s_client -connect localhost:$PORT -tls1_2 -CAfile $C/ca.pem -servername localhost -verify_return_error "$@" 2>&1 < <(printf 'GET / HTTP/1.0\r\n\r\n'; sleep 3); }

echo "== P-256 certificate (PKCS#8 key)"
start p256 $C/good_ec.pem $C/good_ec.key 16
out=$($CURL https://localhost:$PORT/); t "curl GET /" '[[ "$out" == *"Hello from minitls"* ]]' "$out"
head -c 2000000 /dev/urandom > $W/blob
$CURL --data-binary @$W/blob https://localhost:$PORT/echo > $W/back; t "curl POST 2 MB to /echo comes back byte-identical" 'cmp -s $W/blob $W/back'
out=$(SC -groups X25519:P-256 -cipher ECDHE-ECDSA-AES128-GCM-SHA256); t "openssl: X25519 key exchange + AES-128-GCM" '[[ "$out" == *"Server Temp Key: X25519"* && "$out" == *"cipher: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"* && "$out" != *":error:"* ]]' "$(echo "$out" | grep -m1 error)"
out=$(SC -groups P-256 -cipher ECDHE-ECDSA-AES256-GCM-SHA384); t "openssl: P-256 key exchange + AES-256-GCM (SHA-384 PRF)" '[[ "$out" == *"Server Temp Key: ECDH, prime256v1"* && "$out" == *"cipher: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"* && "$out" != *":error:"* ]]' "$(echo "$out" | grep -m1 error)"
out=$(SC -groups P-256 -sigalgs ECDSA+SHA256); t "openssl: P-256 group + ecdsa_secp256r1_sha256 only" '[[ "$out" == *"Hello from minitls"* && "$out" != *":error:"* ]]' "$(echo "$out" | grep -m1 error)"
out=$("$W/cli" -c $C/ca.pem https://localhost:$PORT/ 2>&1); t "minitls client -> minitls server" '[[ "$out" == *"Hello from minitls"* ]]' "$out"
out=$(SC -groups P-384); t "client without P-256 in its groups: refused" '[[ "$out" == *"alert handshake failure"* ]]' "$(echo "$out" | tail -1)"
out=$(timeout 8 openssl s_client -connect localhost:$PORT -tls1_3 -quiet 2>&1 </dev/null); t "TLS 1.3-only client: refused" '[[ "$out" == *"alert"* || "$out" == *"error"* ]]'
out=$(SC -cipher ECDHE-RSA-AES128-GCM-SHA256); t "client offering only RSA suites: refused" '[[ "$out" == *"handshake failure"* ]]' "$(echo "$out" | tail -1)"
head -c 3000 /dev/urandom | timeout 5 bash -c "cat > /dev/tcp/127.0.0.1/$PORT" 2>/dev/null; ok "sent 3 KB of random bytes"
printf '\x16\x03\x01\x00\x30\x01\x00' | timeout 5 bash -c "cat > /dev/tcp/127.0.0.1/$PORT" 2>/dev/null; ok "sent a cut-off ClientHello and hung up"
timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT; exec 3>&-" 2>/dev/null; ok "connected and closed without a byte"
out=$($CURL https://localhost:$PORT/); t "server still answers after the bad clients" '[[ "$out" == *"Hello from minitls"* ]]' "$out"
CP=""; for i in $(seq 1 3); do $CURL https://localhost:$PORT/ > $W/par$i & CP="$CP $!"; done; wait $CP
n=$(cat $W/par* | grep -c "Hello from minitls"); t "3 curl at the same time" '[ "$n" = 3 ]' "$n/3"
finish p256

echo "== P-256 certificate, SEC1 key + certificate chain file"
start sec1 $C/chain.pem $C/good_ec_sec1.key 30
out=$($CURL https://localhost:$PORT/); t "curl GET / (chain of 2 certificates sent)" '[[ "$out" == *"Hello from minitls"* ]]' "$out"
CP=""; for i in $(seq 1 29); do $CURL https://localhost:$PORT/ > $W/pp$i & CP="$CP $!"; done; wait $CP
n=$(cat $W/pp* | grep -c "Hello from minitls"); t "29 curl at the same time, all answered" '[ "$n" = 29 ]' "$n/29"
finish sec1

echo "== P-384 certificate"
start p384 $C/good_p384.pem $C/good_p384.key 3
out=$($CURL https://localhost:$PORT/); t "curl GET / (ECDSA P-384, picks AES-256-GCM/SHA-384)" '[[ "$out" == *"AES_256_GCM_SHA384"* ]]' "$out"
out=$(SC -groups P-384); t "openssl: P-384 key exchange" '[[ "$out" == *"Server Temp Key: ECDH, secp384r1"* && "$out" == *"Hello from minitls"* && "$out" != *":error:"* ]]' "$(echo "$out" | grep -m1 error)"
out=$("$W/cli" -c $C/ca.pem https://localhost:$PORT/ 2>&1); t "minitls client -> minitls server (P-384)" '[[ "$out" == *"Hello from minitls"* ]]' "$out"
finish p384

echo "== startup errors (the server must refuse to start, with a clear message)"
se(){ out=$(timeout 5 "$W/srv" "$2" "$3" -p $(freeport) -n 1 2>&1); rc=$?; want=$4; t "$1" '[ $rc -ne 0 ] && [[ "$out" == *"$want"* ]] && [[ "$out" != *Sanitizer* ]]' "$out"; }
se "key that belongs to another certificate" $C/good_ec.pem $C/wronghost.key "does not belong"
se "RSA certificate" $C/good_rsa.pem $C/good_rsa.key "must have an ECDSA"
se "passphrase-protected key" $C/good_ec.pem $C/enc.key "encrypted private keys"
se "missing certificate file" $C/nope.pem $C/good_ec.key "cannot open"
se "P-384 key with a P-256 certificate" $C/good_ec.pem $C/good_p384.key "curve does not match"

echo; echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
