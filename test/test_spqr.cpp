#include <string>

#include "ratchet/spqr.hpp"
#include "test_support.hpp"

using namespace ratchet;

TEST("Signal SPQR bridge agrees on keys in both directions") {
  SecureBytes<32> secret;
  for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = 17;
  SecureBuffer alice = spqr::initialize(true, secret);
  SecureBuffer bob = spqr::initialize(false, secret);

  for (int turn = 0; turn < 8; ++turn) {
    SecureBuffer& sender = turn % 2 == 0 ? alice : bob;
    SecureBuffer& receiver = turn % 2 == 0 ? bob : alice;
    spqr::Sent sent = spqr::send(sender);
    CHECK(!sent.message.empty());
    spqr::Received received = spqr::receive(receiver, sent.message);
    CHECK(sent.key.equals(received.key));
    sender = std::move(sent.state);
    receiver = std::move(received.state);
  }
}

TEST("Signal SPQR bridge rejects malformed messages") {
  SecureBytes<32> secret;
  for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = 23;
  SecureBuffer alice = spqr::initialize(true, secret);
  SecureBuffer bob = spqr::initialize(false, secret);
  spqr::Sent sent = spqr::send(alice);
  sent.message.clear();
  CHECK_THROWS(spqr::receive(bob, sent.message));
}

namespace {

// The SPQR epoch a message announces in the clear: version byte, then a
// varint epoch (third_party/spqr/src/lib.rs, msg_preamble).
uint64_t spqr_epoch(const std::vector<uint8_t>& msg) {
  uint64_t out = 0;
  for (std::size_t i = 1; i < msg.size() && i <= 10; ++i) {
    out |= static_cast<uint64_t>(msg[i] & 0x7F) << (7 * (i - 1));
    if ((msg[i] & 0x80) == 0) return out;
  }
  return 0;
}

}  // namespace

// Pins the pace that bench/spqr_heal.cpp measures in full: with one
// 32-byte chunk per message, strict alternation needs 2 x (3 header + 36
// encapsulation-key + 5 ct2 chunks) = 88 messages, give or take the
// acknowledgements, to move from one epoch to the next. A change of chunk
// size or of the bridge's parameters shows up here first.
TEST("Signal SPQR bridge advances an epoch in under 100 alternating messages") {
  SecureBytes<32> secret;
  for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = 29;
  SecureBuffer alice = spqr::initialize(true, secret);
  SecureBuffer bob = spqr::initialize(false, secret);
  int first_epoch_two = 0;
  for (int turn = 0; turn < 100 && first_epoch_two == 0; ++turn) {
    SecureBuffer& sender = turn % 2 == 0 ? alice : bob;
    SecureBuffer& receiver = turn % 2 == 0 ? bob : alice;
    spqr::Sent sent = spqr::send(sender);
    if (spqr_epoch(sent.message) == 2) first_epoch_two = turn + 1;
    spqr::Received received = spqr::receive(receiver, sent.message);
    CHECK(sent.key.equals(received.key));
    sender = std::move(sent.state);
    receiver = std::move(received.state);
  }
  CHECK(first_epoch_two > 80);
  CHECK(first_epoch_two < 100);
}

// The other half of the same property: SPQR, like the classical ratchet,
// needs replies. Messages in one direction only never leave the first epoch.
TEST("Signal SPQR bridge stays in its first epoch without replies") {
  SecureBytes<32> secret;
  for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = 31;
  SecureBuffer alice = spqr::initialize(true, secret);
  SecureBuffer bob = spqr::initialize(false, secret);
  for (int i = 0; i < 300; ++i) {
    spqr::Sent sent = spqr::send(alice);
    CHECK_EQ(spqr_epoch(sent.message), uint64_t{1});
    spqr::Received received = spqr::receive(bob, sent.message);
    CHECK(sent.key.equals(received.key));
    alice = std::move(sent.state);
    bob = std::move(received.state);
  }
}
