// Session-level tests: two vaults, a real card exchange, and messages passed
// between them the way `send` and `recv` do it. The ratchet tests drive the
// ratchet directly and the x3dh tests drive the handshake directly; these
// exist for the behaviour that only appears once the two are wired together
// through a VaultStore, which is where a replayed opening message does its
// damage.

#include <string>
#include <vector>

#include "ratchet/session.hpp"
#include "ratchet/app.hpp"
#include "ratchet/message.hpp"
#include "ratchet/store.hpp"
#include "ratchet/wire.hpp"
#include "ratchet/x3dh.hpp"
#include "test_support.hpp"

using namespace ratchet;

namespace {

struct Party {
  IdentitySigningSecretKey sk;
  IdentitySigningPublicKey pk{};
  store::VaultStore vault;
};

// A vault with an identity, one signed prekey, and `otpk_count` one-time
// prekeys -- what `init` produces.
Party make_party(std::size_t otpk_count) {
  Party p;
  bip39::Entropy entropy;
  bip39::generate_entropy(entropy);
  derive_master_seed(entropy, p.vault.seed);
  derive_identity(p.vault.seed, p.sk, p.pk);

  p.vault.signed_prekeys.push_back(prekey::generate_signed_prekey(p.sk, 1));
  p.vault.next_spk_id = 2;
  p.vault.one_time_prekeys = prekey::generate_one_time_prekeys(1, otpk_count);
  p.vault.next_otpk_id = static_cast<uint32_t>(1 + otpk_count);
  app::replenish_pq_prekeys(p.vault, otpk_count);
  return p;
}

// Publishes `from`'s card and imports it into `into` under `alias`, the way
// `card` piped into `add` does.
void introduce(const Party& from, Party& into, const std::string& alias) {
  const pq::MlDsaKeyPair pq_identity = derive_pq_identity(from.vault.seed);
  const std::string card_text = x3dh::export_hybrid_card(
      from.sk, from.pk, pq_identity, from.vault.signed_prekeys.back(),
      from.vault.one_time_prekeys, from.vault.pq_signed_prekeys.back(),
      from.vault.pq_one_time_prekeys);
  const x3dh::ImportedCard imported = x3dh::import_card(card_text);

  store::Contact contact;
  contact.alias = alias;
  contact.identity_pub = imported.identity_pub;
  contact.verified = true;
  contact.minimum_suite = ProtocolSuite::HybridPqxdhV1;
  contact.card = imported.card;
  into.vault.contacts.push_back(std::move(contact));
}

std::array<uint8_t, 32> opening_id(const std::string& block) {
  const message::Envelope env = message::decode(block);
  const std::vector<uint8_t> transcript = message::envelope_aad_prefix(env);
  std::array<uint8_t, 32> id{};
  crypto_hash_sha256(id.data(), transcript.data(), transcript.size());
  return id;
}

}  // namespace

TEST("simultaneous openings converge on the lexicographically smaller session") {
  Party alice = make_party(3);
  Party bob = make_party(3);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string from_alice =
      session::send(alice.vault, alice.sk, alice.pk, 0, "alice opening");
  const std::string from_bob =
      session::send(bob.vault, bob.sk, bob.pk, 0, "bob opening");

  if (opening_id(from_alice) < opening_id(from_bob)) {
    CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, from_alice).plaintext,
             std::string("alice opening"));
    CHECK_THROWS(session::receive(alice.vault, alice.sk, alice.pk, from_bob));
    const std::string reply =
        session::send(bob.vault, bob.sk, bob.pk, 0, "converged");
    CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext,
             std::string("converged"));
  } else {
    CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, from_bob).plaintext,
             std::string("bob opening"));
    CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, from_alice));
    const std::string reply =
        session::send(alice.vault, alice.sk, alice.pk, 0, "converged");
    CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, reply).plaintext,
             std::string("converged"));
  }
}

TEST("sending refuses an existing session below the contact minimum suite") {
  Party alice = make_party(1);
  Party bob = make_party(1);
  introduce(bob, alice, "bob");
  const std::string first =
      session::send(alice.vault, alice.sk, alice.pk, 0, "first");
  CHECK(!first.empty());
  alice.vault.contacts[0].minimum_suite = ProtocolSuite::TripleRatchetV1;
  alice.vault.sessions[0].suite = ProtocolSuite::HybridPqxdhV1;
  CHECK_THROWS(session::send(alice.vault, alice.sk, alice.pk, 0, "second"));
}

TEST("an existing hybrid-only card keeps the v2 conversation readable") {
  Party alice = make_party(1);
  Party bob = make_party(1);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");
  alice.vault.contacts[0].card->maximum_suite = ProtocolSuite::HybridPqxdhV1;
  bob.vault.contacts[0].card->maximum_suite = ProtocolSuite::HybridPqxdhV1;
  const std::string opening = session::send(alice.vault, alice.sk, alice.pk,
                                             0, "legacy hybrid");
  const message::Envelope env = message::decode(opening);
  CHECK_EQ(env.version, uint8_t(2));
  CHECK(env.suite == ProtocolSuite::HybridPqxdhV1);
  CHECK(alice.vault.sessions[0].spqr_state.empty());
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
           std::string("legacy hybrid"));
  const std::string reply = session::send(bob.vault, bob.sk, bob.pk, 0, "reply");
  CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext,
           std::string("reply"));
}

TEST("an existing suite 3 card keeps Triple Ratchet on the previous combiner") {
  Party alice = make_party(1);
  Party bob = make_party(1);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");
  alice.vault.contacts[0].card->maximum_suite = ProtocolSuite::TripleRatchetV1;
  bob.vault.contacts[0].card->maximum_suite = ProtocolSuite::TripleRatchetV1;
  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "suite three");
  const message::Envelope env = message::decode(opening);
  CHECK_EQ(env.version, uint8_t(3));
  CHECK(env.suite == ProtocolSuite::TripleRatchetV1);
  CHECK(!env.spqr_message.empty());
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
           std::string("suite three"));
  const std::string reply =
      session::send(bob.vault, bob.sk, bob.pk, 0, "still three");
  CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext,
           std::string("still three"));
}

TEST("Triple Ratchet state survives vault persistence and rejects forged data atomically") {
  Party alice = make_party(3);
  Party bob = make_party(3);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string opening = session::send(alice.vault, alice.sk, alice.pk,
                                             0, "hello quantum world");
  const message::Envelope first = message::decode(opening);
  CHECK_EQ(first.version, uint8_t(3));
  CHECK(first.suite == ProtocolSuite::XWingTripleRatchetV1);
  CHECK(!first.spqr_message.empty());
  CHECK(!alice.vault.sessions[0].spqr_state.empty());
  std::vector<uint8_t> relabelled = wire::decode_block("MESSAGE", opening);
  relabelled[5] = static_cast<uint8_t>(ProtocolSuite::TripleRatchetV1);
  CHECK_THROWS(session::receive(
      bob.vault, bob.sk, bob.pk,
      wire::encode_block("MESSAGE", relabelled.data(), relabelled.size())));
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
           std::string("hello quantum world"));

  const SecureBuffer saved_alice = store::serialize(alice.vault);
  const SecureBuffer saved_bob = store::serialize(bob.vault);
  alice.vault = store::parse(saved_alice.data(), saved_alice.size());
  bob.vault = store::parse(saved_bob.data(), saved_bob.size());
  CHECK(!bob.vault.sessions[0].spqr_state.empty());

  const std::string reply = session::send(bob.vault, bob.sk, bob.pk, 0, "reply");
  message::Envelope forged = message::decode(reply);
  forged.ciphertext.back() ^= 1;
  const SecureBuffer before = store::serialize(alice.vault);
  CHECK_THROWS(session::receive(alice.vault, alice.sk, alice.pk,
                                 message::encode(forged)));
  const SecureBuffer after = store::serialize(alice.vault);
  CHECK_EQ(before.size(), after.size());
  CHECK(sodium_memcmp(before.data(), after.data(), before.size()) == 0);
  CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext,
           std::string("reply"));
}

TEST("a failed SPQR send leaves the vault untouched") {
  Party alice = make_party(1);
  Party bob = make_party(1);
  introduce(bob, alice, "bob");
  const std::string opening = session::send(alice.vault, alice.sk, alice.pk,
                                             0, "first");
  CHECK(!opening.empty());
  alice.vault.sessions[0].spqr_state.clear();
  const SecureBuffer before = store::serialize(alice.vault);
  CHECK_THROWS(session::send(alice.vault, alice.sk, alice.pk, 0, "second"));
  const SecureBuffer after = store::serialize(alice.vault);
  CHECK_EQ(before.size(), after.size());
  CHECK(sodium_memcmp(before.data(), after.data(), before.size()) == 0);
}

TEST("an opening message that used no one-time prekey cannot be replayed") {
  // No one-time prekeys on Bob's card: this is the case the guard exists for.
  // With one, the prekey is erased on first use and the replay is already
  // refused for want of it.
  Party alice = make_party(3);
  Party bob = make_party(0);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "attack at dawn");

  const session::ReceiveResult first =
      session::receive(bob.vault, bob.sk, bob.pk, opening);
  CHECK_EQ(first.plaintext, std::string("attack at dawn"));
  CHECK(first.session_established);
  CHECK_EQ(bob.vault.accepted_handshakes.size(), std::size_t(1));

  // The same block again is refused rather than re-delivered.
  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, opening));
  CHECK_EQ(bob.vault.accepted_handshakes.size(), std::size_t(1));
}

TEST("a replayed opening message cannot destroy an advanced session") {
  // The damage the guard is really there to stop. The replay does not just
  // re-deliver an old message: accepting it replaces the session, so without
  // the guard everything sent after it stops decrypting for good.
  Party alice = make_party(3);
  Party bob = make_party(0);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "attack at dawn");
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
           std::string("attack at dawn"));

  // Bob replies, which ratchets both sides forward.
  const std::string reply =
      session::send(bob.vault, bob.sk, bob.pk, 0, "roger");
  CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext,
           std::string("roger"));

  const std::string later =
      session::send(alice.vault, alice.sk, alice.pk, 0, "bring the maps");

  // The attacker re-pastes the opening message from weeks ago.
  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, opening));

  // The conversation survives it.
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, later).plaintext,
           std::string("bring the maps"));
}

TEST("an established session rejects an unsolicited second handshake") {
  Party alice = make_party(3);
  Party bob = make_party(0);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string first =
      session::send(alice.vault, alice.sk, alice.pk, 0, "first");
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, first).plaintext,
           std::string("first"));

  // Alice starts over from scratch against the same card.
  alice.vault.sessions.clear();
  const std::string second =
      session::send(alice.vault, alice.sk, alice.pk, 0, "second");

  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, second));
  CHECK_EQ(bob.vault.accepted_handshakes.size(), std::size_t(1));
}

TEST("an opening message that used a one-time prekey is also refused twice") {
  // Belt and braces: here the one-time prekey is what stops the second
  // delivery, and the guard's entry is recorded all the same.
  Party alice = make_party(3);
  Party bob = make_party(3);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "hello");
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
           std::string("hello"));
  CHECK_EQ(bob.vault.one_time_prekeys.size(), std::size_t(2));

  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, opening));
}

TEST("the accepted-handshake list survives a vault round-trip") {
  store::VaultStore s;
  randombytes_buf(s.seed.data(), s.seed.size());

  store::AcceptedHandshake h;
  randombytes_buf(h.initiator_identity.data(), h.initiator_identity.size());
  randombytes_buf(h.ephemeral_pub.data(), h.ephemeral_pub.size());
  h.accepted_at = 1700000000;
  h.spk_id = 7;
  s.accepted_handshakes.push_back(h);

  const SecureBuffer bytes = store::serialize(s);
  const store::VaultStore parsed = store::parse(bytes.data(), bytes.size());

  CHECK_EQ(parsed.accepted_handshakes.size(), std::size_t(1));
  CHECK(parsed.accepted_handshakes[0].initiator_identity == h.initiator_identity);
  CHECK(parsed.accepted_handshakes[0].ephemeral_pub == h.ephemeral_pub);
  CHECK_EQ(parsed.accepted_handshakes[0].accepted_at, h.accepted_at);
  CHECK_EQ(parsed.accepted_handshakes[0].spk_id, h.spk_id);
  CHECK(parsed.handshake_already_accepted(h.initiator_identity, h.ephemeral_pub));
}

TEST("remember_handshake refuses silent replay-history eviction") {
  store::VaultStore s;
  IdentitySigningPublicKey id{};
  randombytes_buf(id.data(), id.size());

  std::vector<x25519::PublicKey> ephemerals;
  for (std::size_t i = 0; i < store::kMaxAcceptedHandshakes; ++i) {
    x25519::PublicKey e{};
    randombytes_buf(e.data(), e.size());
    ephemerals.push_back(e);
    s.remember_handshake(id, e, 1700000000 + i);
  }

  CHECK_EQ(s.accepted_handshakes.size(), store::kMaxAcceptedHandshakes);
  CHECK(s.handshake_already_accepted(id, ephemerals[0]));
  CHECK(s.handshake_already_accepted(id, ephemerals.back()));

  x25519::PublicKey extra{};
  randombytes_buf(extra.data(), extra.size());
  CHECK_THROWS(s.remember_handshake(id, extra, 1700010000));

  // Recording the same handshake twice is a no-op, not a second entry.
  const std::size_t before = s.accepted_handshakes.size();
  s.remember_handshake(id, ephemerals.back(), 1700009999);
  CHECK_EQ(s.accepted_handshakes.size(), before);
}

TEST("remember_handshake prunes records whose signed prekey is gone") {
  // An opening names its signed prekey by id, and receive() looks that id up
  // before decrypting. A record carrying a known id no longer stored names
  // an opening that fails the lookup, so a full list of such spent records
  // must make room instead of refusing new handshakes forever. Timestamps
  // play no role: they are stored for legibility, never for pruning.
  store::VaultStore s;
  IdentitySigningPublicKey id{};
  randombytes_buf(id.data(), id.size());

  constexpr uint32_t kGoneSpk = 41;
  for (std::size_t i = 0; i < store::kMaxAcceptedHandshakes; ++i) {
    x25519::PublicKey e{};
    randombytes_buf(e.data(), e.size());
    s.remember_handshake(id, e, 1700000000 + i, kGoneSpk);
  }
  CHECK_EQ(s.accepted_handshakes.size(), store::kMaxAcceptedHandshakes);

  // Neither retained prekey carries the recorded id: none of the recorded
  // openings can name them, even though the timestamps overlap.
  prekey::SignedPrekey first;
  first.id = 100;
  first.created_at = 1700000000;
  prekey::SignedPrekey second;
  second.id = 101;
  second.created_at = 1700000000;
  s.signed_prekeys.push_back(std::move(first));
  s.signed_prekeys.push_back(std::move(second));

  x25519::PublicKey fresh{};
  randombytes_buf(fresh.data(), fresh.size());
  s.remember_handshake(id, fresh, 1700000000, 101);
  CHECK_EQ(s.accepted_handshakes.size(), std::size_t(1));
  CHECK(s.handshake_already_accepted(id, fresh));
}

TEST("remember_handshake still refuses eviction when nothing is prunable") {
  // Pruning follows prekey removal, not the clock: a full list of records
  // that may still name a retained prekey -- an active flood, not spent
  // history -- must keep failing closed. Here every record names the
  // retained prekey id, so none is provably spent. A backward clock step on
  // the new record must not change that.
  store::VaultStore s;
  IdentitySigningPublicKey id{};
  randombytes_buf(id.data(), id.size());

  prekey::SignedPrekey spk;
  spk.id = 9;
  spk.created_at = 1700000000;
  s.signed_prekeys.push_back(std::move(spk));

  for (std::size_t i = 0; i < store::kMaxAcceptedHandshakes; ++i) {
    x25519::PublicKey e{};
    randombytes_buf(e.data(), e.size());
    s.remember_handshake(id, e, 1700000100 + i, 9);
  }
  x25519::PublicKey extra{};
  randombytes_buf(extra.data(), extra.size());
  CHECK_THROWS(s.remember_handshake(id, extra, 1000, 9));
  CHECK_EQ(s.accepted_handshakes.size(), store::kMaxAcceptedHandshakes);
}

TEST("prune_old_handshakes keeps everything without prekey evidence") {
  // Records with an unknown prekey id (legacy vaults predating the field)
  // can never prove removal, so pruning must change nothing and the ceiling
  // keeps failing closed -- even with no signed prekeys at all, and even
  // when a retained prekey carries no timestamp.
  store::VaultStore s;
  IdentitySigningPublicKey id{};
  randombytes_buf(id.data(), id.size());

  for (std::size_t i = 0; i < store::kMaxAcceptedHandshakes; ++i) {
    x25519::PublicKey e{};
    randombytes_buf(e.data(), e.size());
    s.remember_handshake(id, e, 1000 + i);
  }
  CHECK_EQ(s.prune_old_handshakes(), std::size_t(0));

  prekey::SignedPrekey legacy;  // id 0, created_at 0: nothing known.
  s.signed_prekeys.push_back(std::move(legacy));
  CHECK_EQ(s.prune_old_handshakes(), std::size_t(0));
  CHECK_EQ(s.accepted_handshakes.size(), store::kMaxAcceptedHandshakes);
}

// RU-03. decrypt() ratchets chains, caches skipped keys and can perform a whole
// DH step before the AEAD tag is checked -- it has to, since the tag cannot be
// verified until the key exists. So a forged message rearranges the session and
// only then fails, and the question is whether that rearrangement survives.
//
// It used to survive in memory and was saved from mattering only by `recv` not
// writing the vault when a command throws: a real property, resting on an
// invariant written down nowhere. These tests state it directly, against the
// serialised store, so it holds regardless of what any caller does afterwards.
namespace {

// The bytes a failed delivery must not change.
std::vector<uint8_t> snapshot(const store::VaultStore& vault) {
  const SecureBuffer buf = store::serialize(vault);
  return std::vector<uint8_t>(buf.data(), buf.data() + buf.size());
}

// Corrupts the last byte of the envelope body, which is inside the Poly1305
// tag. Everything structural survives -- the sender id, the flag that says
// whether this is an opening message, the ratchet header -- so the message is
// routed to the right contact and the ratchet is driven exactly as far as a
// genuine one would drive it, and only the tag check fails. Flipping a byte at
// a guessed offset in the armour is not good enough: it tends to break the
// framing instead, and the delivery then fails before the session is touched
// at all, which makes the test pass whether or not the bug is present.
std::string forge(const std::string& block) {
  std::vector<uint8_t> body = wire::decode_block("MESSAGE", block);
  body.back() ^= 0x01u;
  return wire::encode_block("MESSAGE", body.data(), body.size());
}

}  // namespace

TEST("a forged message leaves an established session byte-for-byte unchanged") {
  Party alice = make_party(3);
  Party bob = make_party(3);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  // Establish, and exchange enough that the session carries real state.
  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "one");
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext, "one");
  const std::string reply = session::send(bob.vault, bob.sk, bob.pk, 0, "two");
  CHECK_EQ(session::receive(alice.vault, alice.sk, alice.pk, reply).plaintext, "two");

  const std::string genuine =
      session::send(alice.vault, alice.sk, alice.pk, 0, "three");
  const std::vector<uint8_t> before = snapshot(bob.vault);

  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, forge(genuine)));

  CHECK(snapshot(bob.vault) == before);

  // And the session is not merely unchanged, it still works: the genuine
  // message that follows the forgery decrypts exactly as it would have.
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, genuine).plaintext, "three");
}

TEST("a forged opening message consumes no one-time prekey") {
  Party alice = make_party(3);
  Party bob = make_party(3);
  introduce(bob, alice, "bob");
  introduce(alice, bob, "alice");

  const std::string opening =
      session::send(alice.vault, alice.sk, alice.pk, 0, "hello");
  const std::size_t prekeys_before = bob.vault.one_time_prekeys.size();
  const std::vector<uint8_t> before = snapshot(bob.vault);

  CHECK_THROWS(session::receive(bob.vault, bob.sk, bob.pk, forge(opening)));

  // Erasing the prekey before the message proved genuine would have let anyone
  // exhaust the pool by pasting nonsense.
  CHECK_EQ(bob.vault.one_time_prekeys.size(), prekeys_before);
  CHECK(snapshot(bob.vault) == before);

  // The real opening still establishes the session afterwards.
  CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext, "hello");
}

// The ML-KEM signed prekey rotates with the X25519 one and is kept for the
// same two periods. Until it did, an opening that found no ML-KEM one-time
// prekey left rested its whole post-quantum secret on one seed that lived as
// long as the vault, so a later compromise of the vault exposed every such
// recorded opening.
TEST("rotating the signed prekeys retires the ML-KEM one after two rotations") {
  Party bob = make_party(3);
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{1});
  const uint32_t original = bob.vault.pq_signed_prekeys.back().id;
  const pq::MlKemPublicKey original_pub =
      bob.vault.pq_signed_prekeys.back().key.public_key;

  app::rotate_signed_prekey(bob.vault, bob.sk);
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{2});
  CHECK_EQ(bob.vault.pq_signed_prekeys.front().id, original);
  CHECK(bob.vault.pq_signed_prekeys.back().id != original);
  CHECK(bob.vault.pq_signed_prekeys.back().key.public_key != original_pub);
  CHECK(bob.vault.pq_signed_prekeys.back().created_at != 0);
  // Signed and one-time ML-KEM prekeys share one id counter, so a rotated
  // signed prekey can never take an id a one-time prekey already holds.
  for (const store::PqPrekey& otpk : bob.vault.pq_one_time_prekeys) {
    CHECK(otpk.id != bob.vault.pq_signed_prekeys.back().id);
  }

  app::rotate_signed_prekey(bob.vault, bob.sk);
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{2});
  for (const store::PqPrekey& spk : bob.vault.pq_signed_prekeys) {
    CHECK(spk.id != original);
  }
  CHECK_EQ(bob.vault.signed_prekeys.size(), std::size_t{2});

  // The retired key is gone from what is saved, not merely hidden.
  const SecureBuffer bytes = store::serialize(bob.vault);
  const store::VaultStore reloaded = store::parse(bytes.data(), bytes.size());
  CHECK_EQ(reloaded.pq_signed_prekeys.size(), std::size_t{2});
  for (const store::PqPrekey& spk : reloaded.pq_signed_prekeys) {
    CHECK(spk.id != original);
  }
}

TEST("maintenance rotates a stale ML-KEM signed prekey on its own") {
  // Enough one-time prekeys that maintenance has nothing else to do.
  Party bob = make_party(app::kReplenishThreshold);
  // A vault from before the ML-KEM prekey rotated: a fresh X25519 prekey next
  // to an ML-KEM one as old as the vault.
  bob.vault.pq_signed_prekeys.back().created_at = 1;

  const app::MaintenanceReport first =
      app::maintain_prekeys(bob.vault, bob.pk, bob.sk);
  CHECK(first.pq_spk_rotated);
  CHECK(!first.spk_rotated);
  CHECK(first.changed());
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{2});
  // Catching the ML-KEM prekey up leaves the X25519 retention window alone.
  CHECK_EQ(bob.vault.signed_prekeys.size(), std::size_t{1});

  const app::MaintenanceReport second =
      app::maintain_prekeys(bob.vault, bob.pk, bob.sk);
  CHECK(!second.changed());
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{2});

  // A stale X25519 prekey rotates both, reported once.
  bob.vault.signed_prekeys.back().created_at = 1;
  const app::MaintenanceReport third =
      app::maintain_prekeys(bob.vault, bob.pk, bob.sk);
  CHECK(third.spk_rotated);
  CHECK(!third.pq_spk_rotated);
  CHECK_EQ(bob.vault.signed_prekeys.size(), std::size_t{2});
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{2});
}

TEST("maintenance leaves a missing ML-KEM signed prekey to the next card") {
  // A store from before version 7 has no ML-KEM prekeys until a card is
  // printed. Maintenance has nothing old to rotate there, so it must neither
  // invent a key nor report one as rotated; printing a card creates it.
  Party bob = make_party(app::kReplenishThreshold);
  bob.vault.pq_signed_prekeys.clear();
  bob.vault.pq_one_time_prekeys.clear();

  const app::MaintenanceReport report =
      app::maintain_prekeys(bob.vault, bob.pk, bob.sk);
  CHECK(!report.pq_spk_rotated);
  CHECK(!report.spk_rotated);
  CHECK(!report.changed());
  CHECK(bob.vault.pq_signed_prekeys.empty());

  app::replenish_pq_prekeys(bob.vault, 1);
  CHECK_EQ(bob.vault.pq_signed_prekeys.size(), std::size_t{1});
  CHECK(bob.vault.pq_signed_prekeys.back().created_at != 0);
}

TEST("an opening against a retired ML-KEM signed prekey is refused") {
  // No one-time prekeys of either kind: the opening encapsulates to the
  // ML-KEM signed prekey alone, the case rotation exists for.
  Party alice = make_party(0);
  Party bob = make_party(0);
  introduce(alice, bob, "alice");

  // A card handed out just before one rotation keeps working.
  {
    Party carol = make_party(0);
    introduce(bob, carol, "bob");
    introduce(carol, bob, "carol");
    app::rotate_signed_prekey(bob.vault, bob.sk);
    const std::string opening =
        session::send(carol.vault, carol.sk, carol.pk, 0, "still fine");
    CHECK_EQ(session::receive(bob.vault, bob.sk, bob.pk, opening).plaintext,
             std::string("still fine"));
  }

  // Two ML-KEM rotations later the key the card names is gone, so the
  // opening fails the lookup before anything is decapsulated. The X25519
  // prekey is left in place to show the refusal comes from the ML-KEM side.
  introduce(bob, alice, "bob");
  app::rotate_pq_signed_prekey(bob.vault);
  app::rotate_pq_signed_prekey(bob.vault);
  const std::string stale =
      session::send(alice.vault, alice.sk, alice.pk, 0, "too late");
  bool refused = false;
  try {
    session::receive(bob.vault, bob.sk, bob.pk, stale);
  } catch (const Error& e) {
    refused = std::string(e.what()).find("ML-KEM signed prekey") !=
              std::string::npos;
  }
  CHECK(refused);
  // Only carol's genuine opening is on record; the refused one left none.
  CHECK_EQ(bob.vault.accepted_handshakes.size(), std::size_t{1});
}
