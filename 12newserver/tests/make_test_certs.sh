#!/bin/sh
# make_test_certs.sh DIR : a throw-away test CA + server certificates for the minitls tests (OpenSSL 3)
set -e
D=${1:-certs}; mkdir -p "$D"; cd "$D"
cat > ca.cnf <<'C'
[ ca ]
default_ca = tca
[ tca ]
dir = .
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
policy = pol
copy_extensions = copy
unique_subject = no
[ pol ]
commonName = supplied
C
: > index.txt; echo 1000 > serial
# the test CA (ECDSA P-256) and a second, untrusted CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=minitls test CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other_ca.key -out other_ca.pem -days 30 -subj "/CN=untrusted CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
mk() { # name keyspec san [startdate enddate] [ca]
  n=$1; k=$2; san=$3; sd=$4; ed=$5; ca=${6:-ca}
  openssl req -new -newkey $k -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" -addext "subjectAltName=$san" 2>/dev/null
  if [ -n "$sd" ]; then
    openssl ca -batch -config ca.cnf -cert $ca.pem -keyfile $ca.key -in $n.csr -out $n.pem -startdate $sd -enddate $ed -notext 2>/dev/null
  else
    openssl ca -batch -config ca.cnf -cert $ca.pem -keyfile $ca.key -in $n.csr -out $n.pem -days 30 -notext 2>/dev/null
  fi
}
mk good_ec    "ec -pkeyopt ec_paramgen_curve:P-256" "DNS:localhost"
mk good_rsa   "rsa:2048"                             "DNS:localhost"
mk good_p384  "ec -pkeyopt ec_paramgen_curve:P-384" "DNS:localhost"
mk wronghost  "ec -pkeyopt ec_paramgen_curve:P-256" "DNS:other.example"
mk expired    "ec -pkeyopt ec_paramgen_curve:P-256" "DNS:localhost" 20200101000000Z 20210101000000Z
mk untrusted  "ec -pkeyopt ec_paramgen_curve:P-256" "DNS:localhost" "" "" other_ca
echo "test certificates in $(pwd)"
