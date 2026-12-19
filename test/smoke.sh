#!/usr/bin/env bash
#
# End-to-end smoke test: drives the real CLI binary the way a user would.
#
# The unit tests call into the library; this one runs the shipped executable
# through a whole conversation -- two vaults, a card exchange, a first message
# that carries the X3DH handshake, and a reply that forces a DH ratchet step --
# and checks the plaintext comes out the far end. It is the only test that
# would catch a break in the layers the library tests never touch: argument
# parsing, vault file I/O, the copy-paste block encoding, and the prompts.
#
# Usage: smoke.sh <path-to-ratchet-usb-binary>

set -euo pipefail

BIN="${1:?usage: smoke.sh <path-to-ratchet-usb-binary>}"
if [[ ! -x "$BIN" ]]; then
  echo "smoke: '$BIN' is not an executable" >&2
  exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ALICE="$WORK/alice"
BOB="$WORK/bob"
mkdir -p "$ALICE" "$BOB"

# Argon2id is deliberately expensive in real use. The smoke test is checking
# plumbing, not key stretching, so wind it down to keep CI quick.
CHEAP=(--argon2-time 3 --argon2-mem-kb 65536)

# `init` generates the vault passphrase now; it is shown once in the output.
# This pulls the words back out so the rest of the run can unlock with them.
# The words are joined by single spaces, which is exactly the passphrase the
# program derived from the words it showed, so feeding them back on one line
# unlocks the vault just as typing them one per line does.
extract_phrase() {
  sed -n '/Vault passphrase (write/,/These words unlock/p' "$1" |
    grep -oE '[0-9]+\.[[:space:]]+[a-z]+' | sed -E 's/[0-9]+\.[[:space:]]+//' |
    paste -sd' ' - | sed -E 's/ +$//'
}

fail() {
  echo "smoke: FAIL: $*" >&2
  exit 1
}

step() {
  echo "smoke: $*"
}

# ---------------------------------------------------------------------------

step "creating Alice's vault"
"$BIN" init --usb-path "$ALICE" --otpk-count 3 "${CHEAP[@]}" </dev/null \
  >"$WORK/alice-init.txt" 2>&1 ||
  fail "alice init exited non-zero"
[[ -f "$ALICE/vault.bin" ]] || fail "alice init left no vault.bin"
ALICE_PASS="$(extract_phrase "$WORK/alice-init.txt")"
[[ "$(wc -w <<<"$ALICE_PASS")" -eq 12 ]] ||
  fail "expected a 12-word vault passphrase, got: '$ALICE_PASS'"

step "creating Bob's vault"
"$BIN" init --usb-path "$BOB" --otpk-count 3 "${CHEAP[@]}" </dev/null \
  >"$WORK/bob-init.txt" 2>&1 ||
  fail "bob init exited non-zero"
[[ -f "$BOB/vault.bin" ]] || fail "bob init left no vault.bin"
BOB_PASS="$(extract_phrase "$WORK/bob-init.txt")"
[[ "$(wc -w <<<"$BOB_PASS")" -eq 12 ]] ||
  fail "expected a 12-word vault passphrase, got: '$BOB_PASS'"

# The two vaults must not have landed on the same passphrase by accident.
[[ "$ALICE_PASS" != "$BOB_PASS" ]] ||
  fail "both vaults drew the same passphrase -- the RNG is not random"

# The recovery phrase must be twelve BIP-39 words, and the two vaults must not
# somehow have landed on the same identity.
# The words are laid out in numbered columns, several to a line, so count the
# "<n>. <word>" pairs rather than whitespace-separated tokens.
words="$(sed -n '/Recovery phrase/,/Write these words/p' "$WORK/alice-init.txt" |
         grep -oE '[0-9]+\.[[:space:]]+[a-z]+' | wc -l)"
[[ "$words" -eq 12 ]] || fail "expected a 12-word recovery phrase, counted $words"

# The default output must stay human and must not grow a machine block.
if grep -q "BEGIN RATCHET GUI RESULT" "$WORK/alice-init.txt"; then
  fail "the default init output grew a structured block"
fi

step "structured output is opt-in and round-trips"
STRUCT="$WORK/structured"
mkdir -p "$STRUCT"
"$BIN" init --usb-path "$STRUCT" --otpk-count 1 "${CHEAP[@]}" \
  --structured-output >"$WORK/structured-init.txt" 2>"$WORK/structured-init.err" ||
  fail "structured init exited non-zero: $(cat "$WORK/structured-init.err")"
grep -q "BEGIN RATCHET GUI RESULT" "$WORK/structured-init.txt" ||
  fail "structured init wrote no result block"
if grep -q "BEGIN RATCHET GUI RESULT" "$WORK/structured-init.err"; then
  fail "structured init put its result on stderr"
fi
STRUCT_PASS="$(sed -n 's/^passphrase=//p' "$WORK/structured-init.txt")"
STRUCT_RECOVERY="$(sed -n 's/^recovery=//p' "$WORK/structured-init.txt")"
[[ "$(wc -w <<<"$STRUCT_PASS")" -eq 12 ]] ||
  fail "structured init passphrase is not 12 words"
[[ "$(wc -w <<<"$STRUCT_RECOVERY")" -eq 12 ]] ||
  fail "structured init recovery phrase is not 12 words"
if grep -qF "Vault passphrase (write" "$WORK/structured-init.txt" ||
   grep -qF "Vault passphrase (write" "$WORK/structured-init.err"; then
  fail "structured init still printed the human passphrase grid"
fi

printf '%s\n\n\n' "$STRUCT_PASS" |
  "$BIN" passphrase --usb-path "$STRUCT" --structured-output \
  >"$WORK/structured-rekey.txt" 2>"$WORK/structured-rekey.err" ||
  fail "structured passphrase change exited non-zero"
STRUCT_NEW="$(sed -n 's/^passphrase=//p' "$WORK/structured-rekey.txt")"
[[ "$(wc -w <<<"$STRUCT_NEW")" -eq 12 ]] ||
  fail "structured rekey passphrase is not 12 words"
[[ "$STRUCT_NEW" != "$STRUCT_PASS" ]] ||
  fail "structured rekey did not change the passphrase"

# Cancellation is a valid structured result, not a malformed success.
printf '%s\n\n\033' "$STRUCT_NEW" |
  "$BIN" passphrase --usb-path "$STRUCT" --structured-output \
  >"$WORK/structured-cancel.txt" 2>"$WORK/structured-cancel.err" ||
  fail "structured cancelled rekey exited non-zero"
grep -q "status=cancelled" "$WORK/structured-cancel.txt" ||
  fail "structured cancellation did not report status=cancelled"

step "exporting contact cards"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" card --usb-path "$ALICE" >"$WORK/alice.card" 2>/dev/null ||
  fail "alice card exited non-zero"
printf '%s\n' "$BOB_PASS" |
  "$BIN" card --usb-path "$BOB" >"$WORK/bob.card" 2>/dev/null ||
  fail "bob card exited non-zero"

grep -q "BEGIN RATCHET CARD" "$WORK/alice.card" ||
  fail "alice's card is not a wire block: $(head -c 200 "$WORK/alice.card")"
grep -q "BEGIN RATCHET CARD" "$WORK/bob.card" ||
  fail "bob's card is not a wire block"

if cmp -s "$WORK/alice.card" "$WORK/bob.card"; then
  fail "both vaults produced an identical card -- key generation is not random"
fi

step "importing cards"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" add --usb-path "$ALICE" bob --card "$WORK/bob.card" >/dev/null 2>&1 ||
  fail "alice failed to import bob's card"
printf '%s\n' "$BOB_PASS" |
  "$BIN" add --usb-path "$BOB" alice --card "$WORK/alice.card" >/dev/null 2>&1 ||
  fail "bob failed to import alice's card"

# trust is an authorization, so it refuses to run off a terminal without
# --confirmed, and the refusal must leave the contact unverified. The vault is
# opened (and the fingerprint printed) first; the contact must still be
# unverified afterwards.
printf '%s\n' "$ALICE_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob >/dev/null 2>"$WORK/trust-unconfirmed.err" &&
  fail "trust succeeded without a confirmation"
grep -q "interactive confirmation" "$WORK/trust-unconfirmed.err" ||
  fail "trust failed without saying why: $(cat "$WORK/trust-unconfirmed.err")"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" contacts --usb-path "$ALICE" 2>/dev/null |
  grep -q "bob \[unverified\]" ||
  fail "trust without a confirmation marked bob as verified"

# --show-fingerprint decides nothing; it prints the value the user compares.
printf '%s\n' "$ALICE_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob --show-fingerprint \
  >"$WORK/trust-shown.txt" 2>/dev/null ||
  fail "trust --show-fingerprint exited non-zero"
grep -q "^alias: bob$" "$WORK/trust-shown.txt" ||
  fail "trust --show-fingerprint did not name the contact"
grep -q "^fingerprint: " "$WORK/trust-shown.txt" ||
  fail "trust --show-fingerprint printed no fingerprint"
grep -q "^verified: no$" "$WORK/trust-shown.txt" ||
  fail "trust --show-fingerprint reported the wrong state"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" contacts --usb-path "$ALICE" 2>/dev/null |
  grep -q "bob \[unverified\]" ||
  fail "trust --show-fingerprint changed the vault"

# The value --show-fingerprint printed is the value the confirmation step must
# accept. It is flattened to one line even for a legacy fingerprint, so a front
# end that reads a line at a time passes back exactly what it was shown.
SHOWN_FP="$(sed -n 's/^fingerprint: //p' "$WORK/trust-shown.txt")"
[ -n "$SHOWN_FP" ] ||
  fail "could not read the fingerprint from trust --show-fingerprint"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob --confirmed \
    --expect-fingerprint "$SHOWN_FP" >/dev/null 2>&1 ||
  fail "trust rejected the fingerprint it had just shown"

printf '%s\n' "$ALICE_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob --confirmed >/dev/null 2>&1 ||
  fail "alice failed to verify bob"
printf '%s\n' "$BOB_PASS" |
  "$BIN" trust --usb-path "$BOB" alice --confirmed >/dev/null 2>&1 ||
  fail "bob failed to verify alice"

printf '%s\n' "$ALICE_PASS" |
  "$BIN" contacts --usb-path "$ALICE" 2>/dev/null | grep -q bob ||
  fail "bob is missing from alice's contact list"

# ---------------------------------------------------------------------------
# recv --structured-output: the block a front end reads, with a body chosen to
# imitate it.
#
# These are the first messages of the session: Bob's session starts from Alice's
# opening, so he has to read this one first. (A second opening from Alice would
# be refused, which is the replay guard doing its job.) Both sides have also to
# verify each other before anything is sent.

step "verifying both sides before the framing checks"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob --confirmed >/dev/null 2>&1 ||
  fail "alice could not verify bob"
printf '%s\n' "$BOB_PASS" |
  "$BIN" trust --usb-path "$BOB" alice --confirmed >/dev/null 2>&1 ||
  fail "bob could not verify alice"

# The body is the sender's text, so it carries both GUI markers, a fake block
# that claims a file, and Unicode. None of it may change what the block says.
step "a body that imitates the result block cannot change what recv reports"
MARKER_BEGIN="-----BEGIN RATCHET GUI RESULT-----"
MARKER_END="-----END RATCHET GUI RESULT-----"
FAKE_PAYLOAD="$(printf '%s\nversion=1\ncommand=recv\nkind=file\next=sh\nstaged=yes\npath=/tmp/evil.sh\n%s' \
  "$MARKER_BEGIN" "$MARKER_END")"
SPOOF_PAYLOAD="before
${FAKE_PAYLOAD}after
${MARKER_END}
${MARKER_BEGIN}
unicode: caffè"

# errexit does not fire for a command on the left of a pipe, so the status is
# checked first and the error is only printed when it failed.
SPOOF_BYTES="$(printf '%s' "$SPOOF_PAYLOAD" | wc -c)"
if ! { printf '%s' "$SPOOF_PAYLOAD"; printf '%s\n\n' "$ALICE_PASS"; } |
  "$BIN" send --usb-path "$ALICE" bob --stdin-payload "$SPOOF_BYTES" \
  >"$WORK/spoof1.txt" 2>"$WORK/spoof1.err"; then  true; fi
[[ -s "$WORK/spoof1.txt" ]] ||
  fail "alice could not send the spoofing body: $(cat "$WORK/spoof1.err" 2>/dev/null)"

printf '%s\n%s' "$(cat "$WORK/spoof1.txt")" "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" --stdin-payload \
  "$(wc -c <"$WORK/spoof1.txt")" --stage-file --structured-output \
  >"$WORK/spoof-recv.txt" 2>"$WORK/spoof-recv.err" ||
  fail "bob recv --structured-output exited non-zero: $(cat "$WORK/spoof-recv.err")"

# The block is the last thing on stdout, and it says "text": the message was a
# message, whatever its body spelled.
tail -n 6 "$WORK/spoof-recv.txt" >"$WORK/spoof-block.txt"
[[ "$(tail -n 1 "$WORK/spoof-block.txt")" == "$MARKER_END" ]] ||
  fail "the structured block does not close stdout: $(cat "$WORK/spoof-block.txt")"
grep -qx "kind=text" "$WORK/spoof-block.txt" ||
  fail "a spoofing body changed the kind: $(cat "$WORK/spoof-block.txt")"
grep -q "^command=recv$" "$WORK/spoof-block.txt" ||
  fail "the block is not the recv block"
grep -q "^marker=percent-hex$" "$WORK/spoof-block.txt" ||
  fail "the block does not announce how the body was escaped"
[[ "$(grep -c "^$MARKER_BEGIN$" "$WORK/spoof-recv.txt")" == "1" ]] ||
  fail "the begin marker occurs more than once on stdout"
[[ "$(grep -c "^$MARKER_END$" "$WORK/spoof-recv.txt")" == "1" ]] ||
  fail "the end marker occurs more than once on stdout"
grep -q "%2d:2d:2d:2d:2d" "$WORK/spoof-recv.txt" ||
  fail "the body's own marker was not escaped"

# The same message without --structured-output writes what it always wrote:
# "alias: body" and no block at all. The previous block was not consumed by
# Bob -- it was a message like any other -- so this is simply the next one.
PLAIN_PAYLOAD="$(printf 'plain text %s' "$$")"
PLAIN_BYTES="$(printf '%s' "$PLAIN_PAYLOAD" | wc -c)"
if ! { printf '%s' "$PLAIN_PAYLOAD"; printf '%s\n\n' "$ALICE_PASS"; } |
  "$BIN" send --usb-path "$ALICE" bob --stdin-payload "$PLAIN_BYTES" \
  >"$WORK/plain1.txt" 2>/dev/null; then
  fail "alice could not send the plain message"
fi
printf '%s\n%s' "$(cat "$WORK/plain1.txt")" "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" --stdin-payload "$(wc -c <"$WORK/plain1.txt")" \
  --stage-file >"$WORK/plain1-recv.txt" 2>/dev/null ||
  fail "bob recv (human output) exited non-zero"
[[ "$(cat "$WORK/plain1-recv.txt")" == "alice: $PLAIN_PAYLOAD" ]] ||
  fail "the human recv output changed: $(cat "$WORK/plain1-recv.txt")"

# A file whose type the desktop may execute is announced, reported as a file
# and never staged. `.sh` is in the refused list.
printf '%s\n' "#!/bin/sh" >"$WORK/script.sh"
printf '%s\n' "$BOB_PASS" |
  "$BIN" send --usb-path "$BOB" alice --file "$WORK/script.sh" \
  >"$WORK/script-msg.txt" 2>/dev/null ||
  fail "bob could not send a .sh file"
printf '%s\n%s' "$(cat "$WORK/script-msg.txt")" "$ALICE_PASS" |
  "$BIN" recv --usb-path "$ALICE" --stdin-payload \
  "$(wc -c <"$WORK/script-msg.txt")" --stage-file --structured-output \
  >"$WORK/script-recv.txt" 2>"$WORK/script-recv.err" || true
grep -q "^kind=file$" "$WORK/script-recv.txt" ||
  fail "a refused .sh file is not reported as a file"
grep -q "^ext=sh$" "$WORK/script-recv.txt" ||
  fail "the .sh extension is missing from the block"
grep -q "^staged=no$" "$WORK/script-recv.txt" ||
  fail "a .sh file was staged"
grep -q "not opening it" "$WORK/script-recv.err" ||
  fail "the refusal to open a .sh file is not reported"


# ---------------------------------------------------------------------------
# The conversation itself.

SECRET_A="the crow flies at midnight -- $$"

step "Alice sends the first message (carries the X3DH handshake)"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" send --usb-path "$ALICE" bob "$SECRET_A" >"$WORK/msg1.txt" 2>/dev/null ||
  fail "alice send exited non-zero"

grep -q "BEGIN RATCHET MESSAGE" "$WORK/msg1.txt" ||
  fail "the message is not a wire block"

# The whole point of the tool: the plaintext must not survive into the block.
if grep -qF "the crow flies" "$WORK/msg1.txt"; then
  fail "the plaintext is readable in the encrypted block"
fi

step "Bob receives it"
printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/msg1.txt")" >"$WORK/recv1.txt" 2>"$WORK/recv1.err" ||
  fail "bob recv exited non-zero: $(cat "$WORK/recv1.err")"

grep -qF "$SECRET_A" "$WORK/recv1.txt" ||
  fail "Bob did not recover the plaintext. Got: $(cat "$WORK/recv1.txt")"

# ---------------------------------------------------------------------------
# The reply travels the other way, which forces a DH ratchet step.

SECRET_B="acknowledged, moving to the safe house -- $$"

step "Bob replies (forces a DH ratchet step)"
printf '%s\n' "$BOB_PASS" |
  "$BIN" send --usb-path "$BOB" alice "$SECRET_B" >"$WORK/msg2.txt" 2>/dev/null ||
  fail "bob send exited non-zero"

step "Alice receives the reply"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" recv --usb-path "$ALICE" "$(cat "$WORK/msg2.txt")" >"$WORK/recv2.txt" 2>/dev/null ||
  fail "alice recv exited non-zero"

grep -qF "$SECRET_B" "$WORK/recv2.txt" ||
  fail "Alice did not recover the reply. Got: $(cat "$WORK/recv2.txt")"

# ---------------------------------------------------------------------------
# Out-of-order delivery: send three, deliver the third before the second.

step "Alice sends three more messages"
for i in 1 2 3; do
  printf '%s\n' "$ALICE_PASS" |
    "$BIN" send --usb-path "$ALICE" bob "ordered message $i" >"$WORK/ooo$i.txt" 2>/dev/null ||
    fail "alice send #$i exited non-zero"
done

step "Bob receives them out of order (3, 1, 2)"
for i in 3 1 2; do
  printf '%s\n' "$BOB_PASS" |
    "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/ooo$i.txt")" >"$WORK/ooo-recv$i.txt" 2>/dev/null ||
    fail "bob failed to receive out-of-order message $i"
  grep -qF "ordered message $i" "$WORK/ooo-recv$i.txt" ||
    fail "out-of-order message $i did not decrypt correctly"
done

# ---------------------------------------------------------------------------
# An ephemeral message: the TTL and the burn flag ride inside the encrypted
# plaintext, so the block carries no new cleartext and the receiver unwraps
# the body before displaying it. The notice goes to stderr and the choice to
# the structured block; the plaintext itself must not be in either.

step "an ephemeral message round-trips with its notice"
EPH_SECRET="this burns after reading -- $$"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" send --usb-path "$ALICE" bob --ttl 24h --burn "$EPH_SECRET" \
    >"$WORK/eph.txt" 2>/dev/null ||
  fail "alice ephemeral send exited non-zero"
grep -q "BEGIN RATCHET MESSAGE" "$WORK/eph.txt" ||
  fail "the ephemeral message is not a wire block"
if grep -qF "burns after reading" "$WORK/eph.txt"; then
  fail "the plaintext is readable in the ephemeral block"
fi

printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" --structured-output -- "$(cat "$WORK/eph.txt")" \
    >"$WORK/eph-recv.txt" 2>"$WORK/eph-recv.err" ||
  fail "bob ephemeral recv exited non-zero: $(cat "$WORK/eph-recv.err")"
grep -qF "$EPH_SECRET" "$WORK/eph-recv.txt" ||
  fail "Bob did not recover the ephemeral plaintext. Got: $(cat "$WORK/eph-recv.txt")"
grep -q "(ephemeral" "$WORK/eph-recv.err" ||
  fail "recv printed no ephemeral notice: $(cat "$WORK/eph-recv.err")"
grep -q "^ttl=24h$" "$WORK/eph-recv.txt" ||
  fail "the structured block names no TTL"
grep -q "^burn=yes$" "$WORK/eph-recv.txt" ||
  fail "the structured block names no burn flag"

grep -q "(ephemeral: expires in 24h, burn after reading)" "$WORK/eph-recv.err" ||
  fail "the ephemeral notice names neither the TTL nor the burn flag"

# ---------------------------------------------------------------------------
# The CLI keeps flags and positionals apart with a literal "--". That separator
# is what stops a message beginning with "-" from being read as an option:
# without it the CLI prints its help and exits 0, so a front-end shows
# "operation complete" while nothing was encrypted. The desktop GUI no longer
# passes message text in argv at all; it uses --stdin-payload, tested below.
# This section still pins the CLI's own separator contract in both directions.

step "a message beginning with a dash is encrypted, not read as an option"
DASH_MSG="--file this is a message, not a flag"
printf '%s\n' "$ALICE_PASS" |
  "$BIN" send --usb-path "$ALICE" -- bob "$DASH_MSG" >"$WORK/dash.txt" 2>/dev/null ||
  fail "send rejected a dash-leading message"
grep -q "BEGIN RATCHET MESSAGE" "$WORK/dash.txt" ||
  fail "a dash-leading message produced no wire block"
if grep -qi "usage:" "$WORK/dash.txt"; then
  fail "a dash-leading message was read as an option (the CLI printed its help)"
fi

printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" -- "$(cat "$WORK/dash.txt")" >"$WORK/dash-recv.txt" 2>/dev/null ||
  fail "recv rejected a dash-leading block"
grep -qF -- "$DASH_MSG" "$WORK/dash-recv.txt" ||
  fail "the dash-leading message did not survive the round trip"

# The check above only means something if the unseparated form really does
# swallow the text. Assert that, so the day it stops being true the test says
# so instead of passing vacuously.
printf '%s\n' "$ALICE_PASS" |
  "$BIN" send --usb-path "$ALICE" bob -h >"$WORK/nosep.txt" 2>&1 || true
if grep -q "BEGIN RATCHET MESSAGE" "$WORK/nosep.txt"; then
  fail "the unseparated form encrypted '-h' after all; the separator check is now vacuous"
fi

# ---------------------------------------------------------------------------
# The desktop GUI does not put a message or a received block in the child's
# argv: /proc/<pid>/cmdline is readable by every process of the same user. It
# writes the exact bytes to stdin instead, followed by the passphrase, and tells
# the CLI the payload length with --stdin-payload.

step "a front-end payload on stdin survives Unicode and multiline text"
UNICODE_MSG="prima riga
seconda riga: città 🚀
(una riga vuota segue)

ultima riga"
PAYLOAD_BYTES="$(printf '%s' "$UNICODE_MSG" | wc -c)"
{
  printf '%s' "$UNICODE_MSG"
  printf '%s\n\n' "$ALICE_PASS"
} | "$BIN" send --usb-path "$ALICE" --stdin-payload "$PAYLOAD_BYTES" -- bob \
  >"$WORK/framed1.txt" 2>"$WORK/framed1.err" ||
  fail "send --stdin-payload exited non-zero: $(cat "$WORK/framed1.err")"
grep -q "BEGIN RATCHET MESSAGE" "$WORK/framed1.txt" ||
  fail "send --stdin-payload produced no wire block"

FRAMED_BYTES="$(wc -c <"$WORK/framed1.txt")"
{
  cat "$WORK/framed1.txt"
  printf '%s\n\n' "$BOB_PASS"
} | "$BIN" recv --usb-path "$BOB" --stdin-payload "$FRAMED_BYTES" \
  >"$WORK/framed-recv.txt" 2>"$WORK/framed-recv.err" ||
  fail "recv --stdin-payload exited non-zero: $(cat "$WORK/framed-recv.err")"
grep -qF "città 🚀" "$WORK/framed-recv.txt" ||
  fail "the Unicode/multiline payload did not survive the framed round trip"
grep -qF "(una riga vuota segue)" "$WORK/framed-recv.txt" ||
  fail "the blank line inside the framed payload was not preserved"

# The block must not carry the plaintext. The transport itself is pinned by the
# GUI framing test and by this invocation passing no message argument at all;
# an argv-visible payload would leave the same bytes in this file only after
# encryption, which is not what that check is about.
if grep -qF "prima riga" "$WORK/framed1.txt" ||
   grep -qF "seconda riga" "$WORK/framed1.txt"; then
  fail "the plaintext appears in the ciphertext block"
fi

# ---------------------------------------------------------------------------
# Things that must fail.

step "a tampered message must be rejected"
# Flip a character in the middle of the base64 payload.
python3 - "$WORK/ooo1.txt" "$WORK/tampered.txt" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
lines = open(src).read().splitlines()
body = [i for i, l in enumerate(lines) if l and "-----" not in l and ":" not in l]
i = body[len(body) // 2]
line = lines[i]
j = len(line) // 2
lines[i] = line[:j] + ("A" if line[j] != "A" else "B") + line[j + 1:]
open(dst, "w").write("\n".join(lines) + "\n")
PY

if printf '%s\n' "$BOB_PASS" |
     "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/tampered.txt")" >"$WORK/tampered-out.txt" 2>&1; then
  fail "a tampered message was accepted"
fi

step "--stdin-payload rejects a short stream and a conflicting argument"
# The child must never take a partial payload as if it ended at the declared
# length; that would make the framing silently shift the passphrase.
if printf 'x' | "$BIN" send --usb-path "$ALICE" --stdin-payload 8 -- bob \
     >/dev/null 2>&1; then
  fail "a short --stdin-payload stream was accepted"
fi
# A positional message plus the stdin channel is ambiguous, not a preference.
if printf 'x' | "$BIN" send --usb-path "$ALICE" --stdin-payload 1 -- bob msg \
     >/dev/null 2>&1; then
  fail "--stdin-payload and a positional message were accepted together"
fi

step "a wrong passphrase must be rejected"
if printf 'definitely-not-the-passphrase\n' |
     "$BIN" contacts --usb-path "$ALICE" >/dev/null 2>&1; then
  fail "the vault opened with the wrong passphrase"
fi

step "the vault must not have been written outside the given directory"
[[ ! -e "$HOME/vault.bin" ]] || fail "a vault appeared in the home directory"

# The terminal interface exists, but nothing about a redirected run may reach
# it. This is the check that keeps every scripted use of the program -- this
# script included -- on exactly the path it was on before the interface was
# written.
step "with the input redirected, no arguments is still an error"
out="$("$BIN" </dev/null 2>&1 || true)"
[[ "$out" == *"no command given"* ]] ||
  fail "a bare run off a terminal should still ask for a command, got: $out"
if "$BIN" </dev/null >/dev/null 2>&1; then
  fail "a bare run off a terminal should exit non-zero"
fi

step "the interface refuses to start without a terminal"
out="$("$BIN" ui </dev/null 2>&1 || true)"
[[ "$out" == *"needs a terminal"* ]] ||
  fail "\`ui\` off a terminal should say it needs one, got: $out"
if "$BIN" ui </dev/null >/dev/null 2>&1; then
  fail "\`ui\` off a terminal should exit non-zero"
fi

# ---------------------------------------------------------------------------
# Changing the passphrase: the same vault, a new key, nothing else moved.

step "changing Alice's vault passphrase"
FP_BEFORE="$(printf '%s\n' "$ALICE_PASS" |
  "$BIN" card --usb-path "$ALICE" --fingerprint 2>/dev/null)"
# The passphrase line, the empty line that ends it, then the empty line that
# confirms the change at the "ENTER to confirm, Esc to cancel" prompt.
printf '%s\n\n\n' "$ALICE_PASS" |
  "$BIN" passphrase --usb-path "$ALICE" >"$WORK/alice-rekey.txt" 2>"$WORK/rekey.err" ||
  fail "passphrase change exited non-zero: $(cat "$WORK/rekey.err")"
NEW_PASS="$(extract_phrase "$WORK/rekey.err")"
[[ "$(wc -w <<<"$NEW_PASS")" -eq 12 ]] ||
  fail "expected a 12-word new passphrase, got: '$NEW_PASS'"
[[ "$NEW_PASS" != "$ALICE_PASS" ]] ||
  fail "the passphrase did not change"

if printf '%s\n' "$ALICE_PASS" |
     "$BIN" unlock --usb-path "$ALICE" >/dev/null 2>&1; then
  fail "the old passphrase still opens the vault after the change"
fi

FP_AFTER="$(printf '%s\n' "$NEW_PASS" |
  "$BIN" card --usb-path "$ALICE" --fingerprint 2>/dev/null)" ||
  fail "the new passphrase does not open the vault"
[[ "$FP_BEFORE" == "$FP_AFTER" ]] ||
  fail "the identity changed across a passphrase change"

[[ ! -e "$ALICE/vault.bin.rekey-prepared" ]] ||
  fail "a prepared re-encryption was left behind"

# ---------------------------------------------------------------------------
# Removing a contact also removes its session, so it cannot be talked to again
# until a fresh card is imported.

step "removing a contact drops it and its session"
if printf '%s\n' "$NEW_PASS" |
     "$BIN" remove --usb-path "$ALICE" bob >/dev/null 2>&1; then
  fail "remove without --yes should require a terminal"
fi
printf '%s\n' "$NEW_PASS" |
  "$BIN" remove --usb-path "$ALICE" --yes bob >/dev/null 2>&1 ||
  fail "remove exited non-zero"
if printf '%s\n' "$NEW_PASS" |
     "$BIN" contacts --usb-path "$ALICE" 2>/dev/null | grep -q '^bob '; then
  fail "the removed contact is still listed"
fi
printf '%s\n' "$NEW_PASS" |
  "$BIN" contacts --usb-path "$ALICE" 2>/dev/null | grep -q "No contacts yet" ||
  fail "removing the only contact should leave an empty list"
if printf '%s\n' "$NEW_PASS" |
     "$BIN" remove --usb-path "$ALICE" --yes bob >/dev/null 2>&1; then
  fail "removing a contact that is no longer there should fail"
fi

# ---------------------------------------------------------------------------
# A removed contact can be added back from a fresh card, and a new opening
# works once neither side still holds the old session. Both sides have to
# forget: while Bob still has a live session, the protocol deliberately refuses
# an opening message that would replace it.

step "both sides remove each other and start a fresh session"
printf '%s\n' "$BOB_PASS" |
  "$BIN" card --usb-path "$BOB" >"$WORK/bob2.card" 2>/dev/null ||
  fail "bob could not export a fresh card"
printf '%s\n' "$NEW_PASS" |
  "$BIN" card --usb-path "$ALICE" >"$WORK/alice2.card" 2>/dev/null ||
  fail "alice could not export a fresh card"
printf '%s\n' "$BOB_PASS" |
  "$BIN" remove --usb-path "$BOB" --yes alice >/dev/null 2>&1 ||
  fail "bob could not remove alice"
printf '%s\n' "$NEW_PASS" |
  "$BIN" add --usb-path "$ALICE" bob --card "$WORK/bob2.card" >/dev/null 2>&1 ||
  fail "alice could not re-add bob"
printf '%s\n' "$NEW_PASS" |
  "$BIN" trust --usb-path "$ALICE" bob --confirmed >/dev/null 2>&1 ||
  fail "alice could not re-trust bob"
printf '%s\n' "$BOB_PASS" |
  "$BIN" add --usb-path "$BOB" alice --card "$WORK/alice2.card" >/dev/null 2>&1 ||
  fail "bob could not re-add alice"
printf '%s\n' "$BOB_PASS" |
  "$BIN" trust --usb-path "$BOB" alice --confirmed >/dev/null 2>&1 ||
  fail "bob could not re-trust alice"
printf '%s\n' "$NEW_PASS" |
  "$BIN" send --usb-path "$ALICE" bob "after remove" >"$WORK/remsg.txt" 2>/dev/null ||
  fail "alice could not send after re-adding bob"
printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/remsg.txt")" >"$WORK/rerecv.txt" 2>/dev/null ||
  fail "bob could not receive the message after re-add"
grep -q "after remove" "$WORK/rerecv.txt" ||
  fail "the message after re-add did not decrypt"

# ---------------------------------------------------------------------------
# Multi-user: one content key wrapped once per member through the 1:1 session
# each member already has with the sender. Bob and Carol get the same block;
# each finds the wrapper addressed to their own vault.

step "a group message reaches both members"
CAROL="$WORK/carol"
mkdir -p "$CAROL"
"$BIN" init --usb-path "$CAROL" --otpk-count 3 "${CHEAP[@]}" </dev/null \
  >"$WORK/carol-init.txt" 2>&1 ||
  fail "carol init exited non-zero"
CAROL_PASS="$(extract_phrase "$WORK/carol-init.txt")"

printf '%s\n' "$NEW_PASS" |
  "$BIN" card --usb-path "$ALICE" >"$WORK/alice-for-carol.card" 2>/dev/null ||
  fail "alice could not export a card for carol"
printf '%s\n' "$CAROL_PASS" |
  "$BIN" add --usb-path "$CAROL" alice --card "$WORK/alice-for-carol.card" \
  >/dev/null 2>&1 ||
  fail "carol could not import alice"
printf '%s\n' "$CAROL_PASS" |
  "$BIN" trust --usb-path "$CAROL" alice --confirmed >/dev/null 2>&1 ||
  fail "carol could not trust alice"

printf '%s\n' "$CAROL_PASS" |
  "$BIN" card --usb-path "$CAROL" >"$WORK/carol-for-alice.card" 2>/dev/null ||
  fail "carol could not export a card"
printf '%s\n' "$NEW_PASS" |
  "$BIN" add --usb-path "$ALICE" carol --card "$WORK/carol-for-alice.card" \
  >/dev/null 2>&1 ||
  fail "alice could not import carol"
printf '%s\n' "$NEW_PASS" |
  "$BIN" trust --usb-path "$ALICE" carol --confirmed >/dev/null 2>&1 ||
  fail "alice could not trust carol"

printf '%s\n' "$NEW_PASS" |
  "$BIN" group-send --usb-path "$ALICE" --to bob --to carol "hello group" \
  >"$WORK/group.txt" 2>"$WORK/group.err" ||
  fail "group-send exited non-zero"
grep -q "BEGIN RATCHET GROUP" "$WORK/group.txt" ||
  fail "group-send did not print a GROUP block"

printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/group.txt")" \
  >"$WORK/group-bob.txt" 2>"$WORK/group-bob.err" ||
  fail "bob could not receive the group message"
grep -q "hello group" "$WORK/group-bob.txt" ||
  fail "bob did not decrypt the group message"
grep -q "^(group " "$WORK/group-bob.err" ||
  fail "bob's recv did not label the message as a group"

printf '%s\n' "$CAROL_PASS" |
  "$BIN" recv --usb-path "$CAROL" "$(cat "$WORK/group.txt")" \
  >"$WORK/group-carol.txt" 2>"$WORK/group-carol.err" ||
  fail "carol could not receive the group message"
grep -q "hello group" "$WORK/group-carol.txt" ||
  fail "carol did not decrypt the group message"

# A block that never reaches the caller is kept beside the vault together with
# the advanced ratchet state. /dev/full fails on the first write, so group-send
# has to report the error, leave the outbox behind, and let `outbox` print the
# exact block later.
step "a failed block write is recoverable from the outbox"
cp "$ALICE/vault.bin" "$WORK/pre-outbox-vault.bin"
BEFORE_HASH="$(sha256sum "$ALICE/vault.bin" | awk '{print $1}')"
if printf '%s\n' "$NEW_PASS" |
     "$BIN" group-send --usb-path "$ALICE" --to bob --to carol "lost block" \
     >/dev/full 2>"$WORK/outbox.err"; then
  fail "group-send succeeded with a failing stdout"
fi
grep -q "vault.bin.outbox" "$WORK/outbox.err" ||
  fail "group-send did not point at the outbox: $(cat "$WORK/outbox.err")"
[ -f "$ALICE/vault.bin.outbox" ] ||
  fail "group-send left no outbox after a failed write"
AFTER_HASH="$(sha256sum "$ALICE/vault.bin" | awk '{print $1}')"
[ "$BEFORE_HASH" != "$AFTER_HASH" ] ||
  fail "group-send did not commit the state that the outbox belongs to"
if printf '%s\n' "$NEW_PASS" |
     "$BIN" group-send --usb-path "$ALICE" --to bob --to carol "too soon" \
     >/dev/null 2>&1; then
  fail "group-send overwrote a pending outbox"
fi
# Exercise both the committed binding and a crash before the vault commit.
cp "$ALICE/vault.bin" "$WORK/committed-vault.bin"
cp "$ALICE/vault.bin.outbox" "$WORK/pending-outbox.bin"
printf '%s\n' "$BOB_PASS" |
  "$BIN" send --usb-path "$BOB" alice "incoming during outbox" \
  >"$WORK/incoming.txt" 2>/dev/null || fail "bob could not send"
for binding in committed stale; do
  if [[ "$binding" == stale ]]; then
    cp "$WORK/pre-outbox-vault.bin" "$ALICE/vault.bin"
  fi
  for operation in recv card remove passphrase reset-session; do
    args=()
    case "$operation" in
      recv) args=("$(cat "$WORK/incoming.txt")");;
      card) args=(--rotate-spk);;
      remove) args=(carol --yes);;
      reset-session) args=(bob);;
    esac
    if printf '%s\n' "$NEW_PASS" |
       "$BIN" "$operation" --usb-path "$ALICE" "${args[@]}" \
       > /dev/null 2>"$WORK/blocked.err"; then
      fail "$operation accepted a $binding outbox"
    fi
    cmp "$ALICE/vault.bin.outbox" "$WORK/pending-outbox.bin" ||
      fail "$operation changed the outbox"
  done
  expected="$WORK/committed-vault.bin"
  [[ "$binding" == stale ]] && expected="$WORK/pre-outbox-vault.bin"
  cmp "$ALICE/vault.bin" "$expected" || fail "pending writers changed vault"
  printf '%s\n' "$NEW_PASS" |
    "$BIN" contacts --usb-path "$ALICE" >/dev/null 2>&1 || fail "contacts blocked"
  printf '%s\n' "$NEW_PASS" |
    "$BIN" card --fingerprint --usb-path "$ALICE" >/dev/null 2>&1 || fail "fingerprint blocked"
  if [[ "$binding" == stale ]]; then
    if printf '%s\n' "$NEW_PASS" |
       "$BIN" outbox --usb-path "$ALICE" >/dev/null 2>"$WORK/stale.err"; then
      fail "stale outbox exported"
    fi
    grep -q "does not match" "$WORK/stale.err" || fail "wrong stale error"
  fi
done
cp "$WORK/committed-vault.bin" "$ALICE/vault.bin"
# The vault id and generation in the outbox header are not secret: anyone who
# saw an earlier outbox on the drive can write a matching one. Its body goes to
# stdout, so it must be refused unless it is a real armoured block -- here, a
# planted terminal sequence (OSC 52 clipboard write) behind a genuine header.
python3 - "$WORK/pending-outbox.bin" "$ALICE/vault.bin.outbox" <<'PYFORGE'
import pathlib, struct, sys
pending = pathlib.Path(sys.argv[1]).read_bytes()
header, length = pending[:29], pending[29:33]
fmt = ">I" if struct.unpack(">I", length)[0] == len(pending) - 33 else "<I"
body = (b"-----BEGIN RATCHET GROUP-----\n\x1b]52;c;cm0gLXJmIH4K\x07\n"
        b"-----END RATCHET GROUP-----\n")
out = pathlib.Path(sys.argv[2])
out.unlink()
out.write_bytes(header + struct.pack(fmt, len(body)) + body)
out.chmod(0o600)
PYFORGE
if printf '%s\n' "$NEW_PASS" |
   "$BIN" outbox --usb-path "$ALICE" >"$WORK/forged-out.txt" 2>"$WORK/forged.err"; then
  fail "outbox printed a forged pending block"
fi
[ ! -s "$WORK/forged-out.txt" ] || fail "a forged pending block reached stdout"
grep -q "does not hold a message block" "$WORK/forged.err" ||
  fail "wrong forged-outbox error: $(cat "$WORK/forged.err")"
rm -f "$ALICE/vault.bin.outbox"
cp "$WORK/pending-outbox.bin" "$ALICE/vault.bin.outbox"
chmod 600 "$ALICE/vault.bin.outbox"
printf '%s\n' "$NEW_PASS" |
  "$BIN" outbox --usb-path "$ALICE" >"$WORK/outbox-block.txt" 2>/dev/null ||
  fail "outbox could not re-export the pending block"
python3 - "$WORK/pending-outbox.bin" "$WORK/outbox-block.txt" <<'PYBLOCK'
import pathlib, sys
pending = pathlib.Path(sys.argv[1]).read_bytes()
assert pending[33:] == pathlib.Path(sys.argv[2]).read_bytes()
PYBLOCK
printf '%s\n' "$NEW_PASS" |
  "$BIN" recv --usb-path "$ALICE" "$(cat "$WORK/incoming.txt")" \
  >"$WORK/after-outbox.txt" 2>/dev/null || fail "receive after export failed"
grep -q "incoming during outbox" "$WORK/after-outbox.txt" || fail "incoming lost"
grep -q "BEGIN RATCHET GROUP" "$WORK/outbox-block.txt" ||
  fail "outbox did not print a GROUP block"
[ ! -e "$ALICE/vault.bin.outbox" ] ||
  fail "outbox left the pending file behind"
printf '%s\n' "$BOB_PASS" |
  "$BIN" recv --usb-path "$BOB" "$(cat "$WORK/outbox-block.txt")" \
  >"$WORK/outbox-bob.txt" 2>/dev/null ||
  fail "bob could not receive the recovered group block"
grep -q "lost block" "$WORK/outbox-bob.txt" ||
  fail "the recovered group block did not decrypt"

echo
"$(dirname "$0")/smoke_group_gui.sh" "$BIN"

echo "smoke: all end-to-end checks passed"
