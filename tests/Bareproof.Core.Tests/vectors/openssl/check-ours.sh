#!/bin/sh
# Has OpenSSL check what our code made. Run from this folder: sh check-ours.sh [path to openssl]
# To make new files first, from the repo root:
#   BAREPROOF_VECTORS_OUT=<this folder> dotnet test --solution Bareproof.slnx
set -eu
O=${1:-/opt/homebrew/opt/openssl@3.6/bin/openssl}
PUB=$(mktemp)
trap 'rm -f "$PUB"' EXIT

$O x509 -inform DER -in issuer.der -pubkey -noout > "$PUB"
$O pkeyutl -verify -rawin -in message.bin -pubin -inkey "$PUB" -sigfile ours-signature.bin
for c in ours-issuer.der ours-site.der; do
  $O x509 -inform DER -in $c -noout -subject -dates -ext basicConstraints,keyUsage,subjectAltName
  # -check_ss_sig makes OpenSSL check the self-signature, which it otherwise skips.
  $O verify -check_ss_sig -x509_strict -partial_chain -attime 1798000000 -trusted $c $c
done
