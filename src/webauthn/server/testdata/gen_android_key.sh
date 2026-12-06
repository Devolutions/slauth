#!/usr/bin/env bash
# Regenerates the android-key attestation fixtures used by the tests in ../mod.rs.
#
# Needs OpenSSL 3 (LibreSSL lacks `-copy_extensions` and writes explicit EC parameters):
#   OPENSSL=/opt/homebrew/bin/openssl ./gen_android_key.sh
#
# Each android_*.crt.der is a leaf certificate for the credential key, issued by
# android_ca, carrying the Android key attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
# with a hand-built KeyDescription (https://source.android.com/docs/security/features/keystore/attestation#schema).
# The attestation challenge is SHA-256 of CLIENT_DATA_JSON, which the tests send as clientDataJSON.
set -euo pipefail
cd "$(dirname "$0")"
OPENSSL=${OPENSSL:-openssl}
CLIENT_DATA_JSON='{"type":"webauthn.create","challenge":"YW5kcm9pZC1rZXktdGVzdA","origin":"https://example.com"}'
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# der <tag hex> <content hex>: one DER TLV, content shorter than 256 bytes.
der() {
    local len=$((${#2} / 2))
    if ((len < 128)); then printf '%s%02x%s' "$1" "$len" "$2"; else printf '%s81%02x%s' "$1" "$len" "$2"; fi
}
purpose() { der a1 "$(der 31 "$(for p in "$@"; do der 02 "$(printf %02x "$p")"; done)")"; } # [1] SET OF INTEGER
algorithm() { der a2 "$(der 02 "$(printf %02x "$1")")"; }                                     # [2] INTEGER
all_applications() { der bf8458 0500; }                                                           # [600] NULL
origin() { der bf853e "$(der 02 "$(printf %02x "$1")")"; }                                       # [702] INTEGER

# key_description <challenge hex> <softwareEnforced content hex> <teeEnforced content hex>
key_description() {
    der 30 "$(der 02 00c8)$(der 0a 01)$(der 02 00c8)$(der 0a 01)$(der 04 "$1")$(der 04 '')$(der 30 "$2")$(der 30 "$3")"
}

# leaf <name> <credential key> [KeyDescription hex]: android_<name>.crt.der issued by android_ca.
leaf() {
    local ext=""
    [[ -n ${3:-} ]] && ext="1.3.6.1.4.1.11129.2.1.17=DER:$3"
    printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Android Keystore Key\n[ext]\nbasicConstraints=critical,CA:FALSE\n%s\n' "$ext" >"$TMP/$1.cnf"
    "$OPENSSL" req -new -key "$2" -keyform DER -config "$TMP/$1.cnf" -out "$TMP/$1.csr"
    "$OPENSSL" x509 -req -in "$TMP/$1.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -set_serial "0x$("$OPENSSL" rand -hex 8)" \
        -days 36500 -sha256 -extfile "$TMP/$1.cnf" -extensions ext -outform DER -out "android_$1.crt.der"
}

# Keys: a P-256 CA, a P-256 credential key and an RSA-2048 credential key (PKCS#8 DER, named curve).
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$TMP/ca.key"
"$OPENSSL" req -x509 -new -key "$TMP/ca.key" -subj "/CN=Android Key Attestation Test CA" -days 36500 -sha256 \
    -addext "basicConstraints=critical,CA:TRUE" -out "$TMP/ca.pem"
"$OPENSSL" x509 -in "$TMP/ca.pem" -outform DER -out android_ca.crt.der
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -outform DER -out android_ec.key.der
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER -out android_rsa.key.der

CHALLENGE=$(printf '%s' "$CLIENT_DATA_JSON" | "$OPENSSL" dgst -sha256 -binary | xxd -p -c 256)
OTHER_CHALLENGE=$(printf 'another challenge' | "$OPENSSL" dgst -sha256 -binary | xxd -p -c 256)
EC_TEE="$(purpose 2)$(algorithm 3)$(origin 0)"

leaf ec android_ec.key.der "$(key_description "$CHALLENGE" '' "$EC_TEE")"
leaf ec_software android_ec.key.der "$(key_description "$CHALLENGE" "$(purpose 2)$(algorithm 3)$(origin 0)" '')"
leaf rsa android_rsa.key.der "$(key_description "$CHALLENGE" '' "$(purpose 2 3)$(algorithm 1)$(origin 0)")"
leaf wrong_challenge android_ec.key.der "$(key_description "$OTHER_CHALLENGE" '' "$EC_TEE")"
leaf all_apps_software android_ec.key.der "$(key_description "$CHALLENGE" "$(all_applications)" "$EC_TEE")"
leaf all_apps_tee android_ec.key.der "$(key_description "$CHALLENGE" '' "$(purpose 2)$(algorithm 3)$(all_applications)$(origin 0)")"
leaf origin_imported android_ec.key.der "$(key_description "$CHALLENGE" '' "$(purpose 2)$(algorithm 3)$(origin 2)")"
leaf purpose_verify android_ec.key.der "$(key_description "$CHALLENGE" '' "$(purpose 3)$(algorithm 3)$(origin 0)")"
leaf tee_purpose_wins android_ec.key.der "$(key_description "$CHALLENGE" "$(purpose 2)" "$(purpose 3)$(algorithm 3)$(origin 0)")"
leaf no_extension android_ec.key.der
