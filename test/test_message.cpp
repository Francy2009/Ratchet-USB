#include <sodium.h>

#include <string>

#include "ratchet/message.hpp"
#include "ratchet/wire.hpp"
#include "test_support.hpp"

using namespace ratchet;

namespace {

message::Envelope make_envelope(bool with_initial) {
  message::Envelope env;
  randombytes_buf(env.sender_id.data(), env.sender_id.size());
  if (with_initial) {
    message::InitialFields f;
    randombytes_buf(f.initiator_identity_pub.data(), f.initiator_identity_pub.size());
    f.spk_id = 42;
    f.otpk_id = 7;
    env.initial = f;
  }
  randombytes_buf(env.header.dh_pub.data(), env.header.dh_pub.size());
  env.header.pn = 3;
  env.header.n = 9;
  env.ciphertext = {1, 2, 3, 4, 5, 250, 251, 252};
  return env;
}

}  // namespace

TEST("an envelope with X3DH fields round-trips through encode/decode") {
  const message::Envelope original = make_envelope(/*with_initial=*/true);
  const std::string text = message::encode(original);
  CHECK(text.find("-----BEGIN RATCHET MESSAGE-----") != std::string::npos);

  const message::Envelope decoded = message::decode(text);
  CHECK(decoded.sender_id == original.sender_id);
  CHECK(decoded.initial.has_value());
  CHECK(decoded.initial->initiator_identity_pub ==
       original.initial->initiator_identity_pub);
  CHECK_EQ(decoded.initial->spk_id, original.initial->spk_id);
  CHECK(decoded.initial->otpk_id.has_value());
  CHECK_EQ(*decoded.initial->otpk_id, *original.initial->otpk_id);
  CHECK(decoded.header.dh_pub == original.header.dh_pub);
  CHECK_EQ(decoded.header.pn, original.header.pn);
  CHECK_EQ(decoded.header.n, original.header.n);
  CHECK(decoded.ciphertext == original.ciphertext);
}

TEST("an envelope without X3DH fields round-trips too") {
  const message::Envelope original = make_envelope(/*with_initial=*/false);
  const std::string text = message::encode(original);
  const message::Envelope decoded = message::decode(text);

  CHECK(decoded.sender_id == original.sender_id);
  CHECK(!decoded.initial.has_value());
  CHECK(decoded.header.dh_pub == original.header.dh_pub);
  CHECK(decoded.ciphertext == original.ciphertext);
}

TEST("mismatched suite version and absent SPQR message are rejected") {
  message::Envelope env = make_envelope(/*with_initial=*/false);
  const std::string valid = message::encode(env);
  std::vector<uint8_t> raw = wire::decode_block("MESSAGE", valid);
  raw[5] = static_cast<uint8_t>(ProtocolSuite::TripleRatchetV1);
  CHECK_THROWS(message::decode(
      wire::encode_block("MESSAGE", raw.data(), raw.size())));

  env.suite = ProtocolSuite::TripleRatchetV1;
  CHECK_THROWS(message::encode(env));
}

TEST("v3 Triple Ratchet envelope carries an authenticated SPQR message") {
  message::Envelope env = make_envelope(/*with_initial=*/true);
  env.version = 3;
  env.suite = ProtocolSuite::TripleRatchetV1;
  env.spqr_message = {1, 2, 3, 4, 5};
  const std::string block = message::encode(env);
  const message::Envelope parsed = message::decode(block);
  CHECK(parsed.suite == ProtocolSuite::TripleRatchetV1);
  CHECK_EQ(parsed.version, uint8_t(3));
  CHECK(parsed.spqr_message == env.spqr_message);
  CHECK(message::envelope_aad_prefix(parsed) == message::envelope_aad_prefix(env));
}

TEST("v3 X-Wing envelope carries an authenticated SPQR message") {
  message::Envelope env = make_envelope(/*with_initial=*/true);
  env.version = 3;
  env.suite = ProtocolSuite::XWingTripleRatchetV1;
  env.spqr_message = {9, 8, 7};
  const std::string block = message::encode(env);
  const message::Envelope parsed = message::decode(block);
  CHECK(parsed.suite == ProtocolSuite::XWingTripleRatchetV1);
  CHECK(parsed.spqr_message == env.spqr_message);
  CHECK(message::envelope_aad_prefix(parsed) == message::envelope_aad_prefix(env));

  env.spqr_message.clear();
  CHECK_THROWS(message::encode(env));
}

TEST("noncanonical envelope flags are rejected before authentication") {
  const std::string block = message::encode(make_envelope(true));
  const std::vector<uint8_t> original = wire::decode_block("MESSAGE", block);
  // magic(4), version(1), suite(1), sender id(8), then initial flag.
  for (const std::size_t offset : {std::size_t(14), std::size_t(51)}) {
    std::vector<uint8_t> changed = original;
    CHECK_EQ(changed[offset], uint8_t(1));
    changed[offset] = 2;
    CHECK_THROWS(message::decode(wire::encode_block(
        "MESSAGE", changed.data(), changed.size())));
  }
}

TEST("decode tolerates the block being pasted with extra surrounding text and reflow") {
  const message::Envelope original = make_envelope(/*with_initial=*/false);
  std::string text = message::encode(original);

  std::string mangled = "some chat app said:\n\n" + text + "\n\n-- sent from my phone";
  // Simulate line reflow by removing a couple of newlines inside the block.
  const size_t first_nl = mangled.find('\n', mangled.find("BEGIN"));
  if (first_nl != std::string::npos) {
    mangled.erase(first_nl, 1);
  }

  const message::Envelope decoded = message::decode(mangled);
  CHECK(decoded.ciphertext == original.ciphertext);
}

TEST("header_aad changes if any header field changes") {
  message::RatchetHeader h1;
  randombytes_buf(h1.dh_pub.data(), h1.dh_pub.size());
  h1.pn = 1;
  h1.n = 2;

  message::RatchetHeader h2 = h1;
  h2.n = 3;

  CHECK(message::header_aad(h1) != message::header_aad(h2));
}

TEST("decode rejects a card block where a message was expected") {
  CHECK_THROWS(message::decode(
      "-----BEGIN RATCHET CARD-----\nAAAA\n-----END RATCHET CARD-----\n"));
}

TEST("wire encode_block/decode_block round-trip and reject a label mismatch") {
  const std::vector<uint8_t> data = {0, 1, 2, 3, 255, 254, 253};
  const std::string block = wire::encode_block("TEST", data.data(), data.size());
  const std::vector<uint8_t> decoded = wire::decode_block("TEST", block);
  CHECK(decoded == data);

  CHECK_THROWS(wire::decode_block("OTHER", block));
  CHECK_THROWS(wire::decode_block("TEST", "no markers here"));
}

TEST("wire reports a block whose dashes an editor has changed") {
  // LibreOffice and chat apps turn "--" into an en dash. The label is still
  // there, so the error has to say what actually happened rather than "BEGIN
  // marker not found".
  const std::string mangled =
      "\u2013\u2013\u2013\u2013\u2013BEGIN RATCHET TEST\u2013\u2013\u2013\u2013\u2013\n"
      "AAAA\n\u2013\u2013\u2013\u2013\u2013END RATCHET TEST\u2013\u2013\u2013\u2013\u2013\n";
  bool specific = false;
  try {
    (void)wire::decode_block("TEST", mangled);
  } catch (const Error& e) {
    specific = std::string(e.what()).find("altered dashes") != std::string::npos;
  }
  CHECK(specific);
}

TEST("an armoured block with nothing between its markers is refused") {
  // Found by fuzz_parsers under UBSan: an empty payload used to reach
  // sodium_base642bin with a null output pointer. It is refused up front now,
  // for every label, with whitespace-only padding counted as empty.
  CHECK_THROWS(wire::decode_block(
      "MESSAGE", "-----BEGIN RATCHET MESSAGE-----\n-----END RATCHET MESSAGE-----\n"));
  CHECK_THROWS(wire::decode_block(
      "CARD", "-----BEGIN RATCHET CARD-----\n \n\t\n-----END RATCHET CARD-----"));
  CHECK_THROWS(message::decode(
      "-----BEGIN RATCHET MESSAGE----------END RATCHET MESSAGE-----"));
}
