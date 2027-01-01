#!/bin/sh
# Creates the PKI and signed test messages used by the X.509 and signature tests.
# Usage: make_test_pki.sh <output-directory>
set -e
OUT="$1"
mkdir -p "$OUT"
cd "$OUT"
EXT_CA="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign"
EXT_INT="basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign"
EXT_LEAF="basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
subjectAltName=DNS:localhost,DNS:*.example.test"
printf '%s\n' "$EXT_CA" > ca.cnf
printf '%s\n' "$EXT_INT" > int.cnf
printf '%s\n' "$EXT_LEAF" > leaf.cnf

# EC chain: root -> intermediate -> leaf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ec_root.key -out ec_root.pem -days 3650 -subj "/CN=TinyTLS EC Root" -config /dev/null \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ec_int.key \
  -out ec_int.csr -subj "/CN=TinyTLS EC Intermediate" 2>/dev/null
openssl x509 -req -in ec_int.csr -CA ec_root.pem -CAkey ec_root.key -CAcreateserial \
  -out ec_int.pem -days 3000 -extfile int.cnf 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ec_leaf.key \
  -out ec_leaf.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in ec_leaf.csr -CA ec_int.pem -CAkey ec_int.key -CAcreateserial \
  -out ec_leaf.pem -days 30 -extfile leaf.cnf 2>/dev/null
# Leaf valid for 30 days only: tests for expiry use a time after notAfter.
cat ec_leaf.pem ec_int.pem > ec_leaf_chain.pem

# RSA chain: root -> leaf
openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa_root.key -out rsa_root.pem -days 3650 \
  -subj "/CN=TinyTLS RSA Root" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout rsa_leaf.key -out rsa_leaf.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in rsa_leaf.csr -CA rsa_root.pem -CAkey rsa_root.key -CAcreateserial \
  -out rsa_leaf.pem -days 30 -extfile leaf.cnf 2>/dev/null

# Unrelated trust anchor for negative tests.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout evil.key \
  -out evil_root.pem -days 3650 -subj "/CN=Evil Root" \
  -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null

# Signed message for CertificateVerify-style signature tests.
printf 'tinytls signature test message' > msg.bin
openssl dgst -sha256 -sign ec_leaf.key -out ec_sig.der msg.bin
openssl dgst -sha256 -sign rsa_leaf.key -out rsa_pkcs1_sig.bin msg.bin
openssl dgst -sha256 -sign rsa_leaf.key -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:32 -out rsa_pss_sig.bin msg.bin
# Public keys in SPKI DER form.
openssl pkey -in ec_leaf.key -pubout -outform DER -out ec_leaf_spki.der
openssl pkey -in rsa_leaf.key -pubout -outform DER -out rsa_leaf_spki.der
echo "PKI ready in $OUT"

# Ed25519 keys and signatures over messages around the SHA-512 block boundaries.
for n in 0 1 32 47 48 63 64 111 112 200 1023; do
  openssl genpkey -algorithm ed25519 -outform DER -out "ed_$n.key" 2>/dev/null
  openssl pkey -inform DER -in "ed_$n.key" -pubout -outform DER -out "ed_$n.pub" 2>/dev/null
  cat ec_root.pem ec_int.pem | head -c "$n" > "ed_$n.msg"
  openssl pkeyutl -sign -rawin -keyform DER -inkey "ed_$n.key" -in "ed_$n.msg" -out "ed_$n.sig" 2>/dev/null \
    || rm -f "ed_$n.sig"
done

# Server identities: a SEC 1 key, an Ed25519 chain, and a P-256 certificate issued by a
# P-384 CA with SHA-384, as public CAs do. TinyTLS cannot verify the last one, but must serve it.
openssl ec -in ec_leaf.key -out ec_leaf_sec1.key 2>/dev/null
for name in ed25519 p384; do
  case $name in
    ed25519) ca="ed25519"; leaf="ed25519"; digest="" ;;
    p384) ca="ec -pkeyopt ec_paramgen_curve:secp384r1"; leaf="ec -pkeyopt ec_paramgen_curve:prime256v1"; digest="-sha384" ;;
  esac
  openssl req -x509 -newkey $ca $digest -nodes -keyout ${name}_root.key -out ${name}_root.pem -days 3650 \
    -subj "/CN=TinyTLS $name Root" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
  openssl req -newkey $leaf -nodes -keyout ${name}_leaf.key -out ${name}_leaf.csr -subj "/CN=localhost" 2>/dev/null
  openssl x509 -req -in ${name}_leaf.csr $digest -CA ${name}_root.pem -CAkey ${name}_root.key -CAcreateserial \
    -out ${name}_leaf.pem -days 30 -extfile leaf.cnf 2>/dev/null
done

# DER forms of the keys.
openssl pkcs8 -topk8 -nocrypt -in ec_leaf.key -outform DER -out ec_leaf_key.der
openssl ec -in ec_leaf.key -outform DER -out ec_leaf_sec1.der 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in ed25519_leaf.key -outform DER -out ed25519_leaf_key.der

# Chains with restrictions. issue <name> <issuer> <key> <extensions>: the subject is the name.
issue() {
  openssl req -new -key "$3" -subj "/CN=$1" -out "$1.csr" 2>/dev/null
  printf '%s\n' "$4" > "$1.cnf"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$5" -CAcreateserial -out "$1.pem" -days 30 \
    -extfile "$1.cnf" 2>/dev/null
}
CA="basicConstraints=critical,CA:TRUE"
SIGN="keyUsage=critical,keyCertSign"
SAN="subjectAltName=DNS:localhost"
issue r_int_free ec_root ec_int.key "$CA
$SIGN" ec_root.key
issue r_int_nosign ec_root ec_int.key "$CA
keyUsage=critical,cRLSign" ec_root.key
for int in ec_int r_int_free; do  # a CA below an intermediate with and without pathlen:0
  issue r_sub_$int $int evil.key "$CA
$SIGN" ec_int.key
  issue r_deep_$int r_sub_$int ec_leaf.key "$SAN" evil.key
  cat r_deep_$int.pem r_sub_$int.pem $int.pem > r_deep_${int}_chain.pem
done
issue r_nosign r_int_nosign ec_leaf.key "$SAN" ec_int.key
cat r_nosign.pem r_int_nosign.pem > r_nosign_chain.pem
issue r_critical ec_root ec_leaf.key "$SAN
1.2.3.4=critical,ASN1:NULL" ec_root.key
issue r_uncritical ec_root ec_leaf.key "$SAN
1.2.3.4=ASN1:NULL" ec_root.key
issue r_client ec_root ec_leaf.key "$SAN
extendedKeyUsage=critical,clientAuth" ec_root.key
issue r_server ec_root ec_leaf.key "$SAN
extendedKeyUsage=critical,clientAuth,serverAuth
keyUsage=critical,digitalSignature
certificatePolicies=critical,1.2.3.4" ec_root.key
issue r_encipher ec_root ec_leaf.key "$SAN
keyUsage=critical,keyEncipherment" ec_root.key
