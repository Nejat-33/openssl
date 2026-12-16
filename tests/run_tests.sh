#!/usr/bin/env bash
export RSA_PASSPHRASE="test-pass-123"   # test-only shortcut
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=./bin; fails=0
t()  { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS: $d"; else echo "FAIL: $d"; fails=$((fails+1)); fi; }
tn() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL: $d"; fails=$((fails+1)); else echo "PASS: $d"; fi; }

mkdir "$T/a" "$T/c"
t  "keygen 2048"                 $B/keygen 2048 "$T/a"
t  "keygen 3072"                 $B/keygen 3072 "$T/c"
tn "keygen refuses overwrite"    $B/keygen 2048 "$T/a"
t  "private key mode is 600"     test "$(stat -c %a "$T/a/private.pem")" = "600"
tn "invalid key size rejected"   $B/keygen 1024 "$T"

echo "Hello RSA" > "$T/msg"
t  "encrypt"                     $B/rsa_encrypt "$T/a/public.pem" "$T/msg" "$T/msg.enc"
t  "decrypt"                     $B/rsa_decrypt "$T/a/private.pem" "$T/msg.enc" "$T/msg.dec"
t  "round trip matches"          cmp "$T/msg" "$T/msg.dec"
tn "wrong private key fails"     $B/rsa_decrypt "$T/c/private.pem" "$T/msg.enc" "$T/x"
tn "wrong passphrase fails"      env RSA_PASSPHRASE=wrong $B/rsa_decrypt "$T/a/private.pem" "$T/msg.enc" "$T/x"

head -c 500 /dev/urandom > "$T/big"
tn "oversized message rejected"  $B/rsa_encrypt "$T/a/public.pem" "$T/big" "$T/big.enc"

cp "$T/msg.enc" "$T/bad.enc"
printf '\x00\xff' | dd of="$T/bad.enc" bs=1 seek=10 conv=notrunc 2>/dev/null
tn "tampered ciphertext fails"   $B/rsa_decrypt "$T/a/private.pem" "$T/bad.enc" "$T/x"

$B/rsa_encrypt "$T/a/public.pem" "$T/msg" "$T/msg2.enc" >/dev/null
tn "OAEP is randomized"          cmp "$T/msg.enc" "$T/msg2.enc"

echo; [ $fails -eq 0 ] && echo "ALL TESTS PASSED" || echo "$fails TEST(S) FAILED"
exit $fails