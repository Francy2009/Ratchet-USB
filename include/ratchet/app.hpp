#ifndef RATCHET_APP_HPP
#define RATCHET_APP_HPP

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

#include "ratchet/identity.hpp"
#include "ratchet/prekey.hpp"
#include "ratchet/rollback.hpp"
#include "ratchet/secure.hpp"
#include "ratchet/store.hpp"
#include "ratchet/vault.hpp"

// The operations a front end performs on a vault, with no front end in them.
//
// These used to live in the anonymous namespace of main.cpp, which was fine
// while the command line was the only way in. It is not any more: the terminal
// interface in ui.cpp needs the same open-modify-reseal sequence, and two
// copies of the code that decides when a prekey is stale is exactly the kind of
// duplication that ends with the two of them disagreeing.
//
// Nothing here prompts, and nothing here prints except where an ostream is
// passed in explicitly. A full-screen interface cannot have a library writing
// to stdout behind its back, so anything a caller might want to report is
// returned rather than printed.
namespace ratchet::app {

// Below this many one-time prekeys left, the pool gets topped back up.
inline constexpr std::size_t kReplenishThreshold = 5;
// How long a signed prekey is trusted before it is rotated automatically.
inline constexpr uint64_t kSpkMaxAgeDays = 30;
inline constexpr uint64_t kSpkMaxAgeSeconds = kSpkMaxAgeDays * 24 * 60 * 60;

// A vault as it sits on the drive: the raw bytes and the parsed header. Split
// out from opening it so a caller can find out whether a path holds a real
// vault -- and fail on a truncated or corrupt one -- before asking anybody for
// a passphrase.
struct VaultFile {
  vault::FileLock lock;
  std::filesystem::path path;
  std::vector<uint8_t> bytes;
  vault::VaultHeader header{};
  rollback::Digest digest{};
};

// Reads and validates the container. Throws Error if the file is missing, too
// short, or does not carry the magic and a supported version.
VaultFile read_vault(const std::filesystem::path& path);

struct OpenedVault {
  vault::FileLock lock;
  store::VaultStore store;
  vault::Params params;     // reused on save, so a re-seal keeps the original cost
  SecureString passphrase;  // held so a mutating command only has to ask once
  rollback::Status rollback_status = rollback::Status::Unprotected;
  rollback::Digest vault_digest{};
  uint8_t vault_version = 0;
};

// Derives the key with Argon2id, unseals and parses. Throws Error on a wrong
// passphrase -- deliberately the same error a tampered file gives.
OpenedVault open_vault(VaultFile file, SecureString passphrase,
                       bool allow_legacy = false);

void save_vault(const std::filesystem::path& path, store::VaultStore& store,
                const vault::Params& params, const SecureString& passphrase);

// Re-encrypts the same vault under a new passphrase, keeping the identity, the
// contacts, the prekeys and the sessions exactly as they are.
//
// The operation is recoverable rather than merely atomic: the new container is
// written to a sibling prepared file first, read back, decrypted with the new
// passphrase and parsed again, and only then promoted over vault.bin with a
// single rename. An interruption at any earlier point leaves the original
// vault untouched and a prepared file that the next attempt overwrites. The
// host rollback anchor, if one is enrolled, is moved to the new digest so the
// change is not mistaken for a rollback on the next open.
void rekey_vault(const std::filesystem::path& path, store::VaultStore& store,
                 const vault::Params& params,
                 const SecureString& new_passphrase);

// Enrolls the current authenticated USB state in the host Secret Service.
// This is deliberately separate from open: host trust is an explicit
// user action, never a side effect of merely inserting a drive.
void enroll_rollback_anchor(const OpenedVault& opened);

// Canonicalises `usb_path` and checks it is a directory this user can write
// to. Throws Error naming the problem otherwise.
std::filesystem::path validate_usb_path(const std::filesystem::path& usb_path);

// Whether `usb_path` sits on the same filesystem as the user's home directory,
// which usually means it is the host disk rather than a removable drive. Best
// effort: a mount layout cannot be told apart from a removable one with
// certainty, so the callers warn rather than refuse.
bool is_on_host_filesystem(const std::filesystem::path& usb_path);

// Seconds elapsed since `stamped_at`, saturating at zero.
//
// Both operands are unsigned, so a timestamp in the future -- a clock that
// went backwards, a drive carried to a machine whose clock is wrong -- makes
// the plain subtraction wrap to something enormous. Where that fed a
// "is this too old?" test the answer came back yes, every time.
uint64_t age_seconds(uint64_t now, uint64_t stamped_at);

// Re-signs any stored prekey whose signature does not verify under the current
// scheme. A vault written before the signature covered a context string and
// the prekey id has perfectly good key pairs and stale signatures; rotating
// them instead would invalidate every card already handed out, for no reason.
bool resign_stale_prekeys(store::VaultStore& store,
                          const IdentitySigningPublicKey& identity_pk,
                          const IdentitySigningSecretKey& identity_sk);

// What maintain_prekeys did, so the caller can report it in its own way.
struct MaintenanceReport {
  bool resigned = false;
  bool spk_rotated = false;     // both signed prekeys, X25519 and ML-KEM
  bool pq_spk_rotated = false;  // only the ML-KEM one (it alone was stale)
  std::size_t otpk_had = 0;    // how many were left before topping up
  std::size_t otpk_added = 0;  // zero when the pool was healthy
  bool changed() const {
    return resigned || spk_rotated || pq_spk_rotated || otpk_added > 0;
  }
};

// Rotates the signed prekeys once they have aged past kSpkMaxAgeDays, and tops
// the one-time prekey pool back up when it drops below kReplenishThreshold.
//
// The X25519 and ML-KEM signed prekeys age independently: a stale X25519 one
// rotates both (they are published together, so they move together), while an
// ML-KEM one that is stale on its own -- as in any vault older than
// kSpkMaxAgeDays from before the ML-KEM prekey rotated at all -- is rotated by
// itself, so catching it up does not cut short the X25519 prekey's retention
// window. A missing ML-KEM signed prekey is not created here; the first card
// printed creates it (replenish_pq_prekeys).
MaintenanceReport maintain_prekeys(store::VaultStore& store,
                                   const IdentitySigningPublicKey& identity_pk,
                                   const IdentitySigningSecretKey& identity_sk);

// Adds `count` fresh one-time prekeys, advancing the id counter.
void replenish_one_time_prekeys(store::VaultStore& store, std::size_t count);
void replenish_pq_prekeys(store::VaultStore& store, std::size_t one_time_count);

// Generates a new signed prekey and keeps only the newest two: a peer who
// grabbed the card just before rotation may still send against the old one.
// Rotates the ML-KEM signed prekey along with the X25519 one (see
// rotate_pq_signed_prekey), so `card --rotate-spk` refreshes both halves of
// what a card publishes.
void rotate_signed_prekey(store::VaultStore& store,
                          const IdentitySigningSecretKey& identity_sk);

// Generates a new ML-KEM-768 signed prekey and keeps only the newest two.
//
// This is what makes an opening's post-quantum secret forward secret. When no
// ML-KEM one-time prekey is left, an opening encapsulates to the signed one
// alone, and its classical half is no protection against an adversary who
// records traffic now and has a quantum computer later. The whole opening
// secret then rests on the ML-KEM signed prekey's private seed staying secret
// -- for as long as that seed exists. While it was never rotated, whoever
// later obtained the vault (the drive and its passphrase) could decapsulate
// every recorded opening that ever used it. Rotating on the same schedule as
// the X25519 prekey bounds that to the openings of the last two periods
// (rotation runs when the vault is unlocked, so a period can be longer than
// kSpkMaxAgeDays for a vault that is rarely opened).
//
// The id comes from next_pq_prekey_id, the counter the one-time ML-KEM
// prekeys also draw from, so a signed and a one-time id never collide and an
// id is never reused for a different key. Peers find the key by id
// (session::receive searches every stored signed prekey), so keeping the
// previous one leaves a card handed out just before the rotation working.
// There is no signature to make here: the card's ML-KEM prekey signatures are
// computed when the card is exported, from whichever key is newest.
void rotate_pq_signed_prekey(store::VaultStore& store);

// Throws away every skipped message key nobody claimed in time, returning how
// many were dropped. `session::receive` already does this for the session it
// touches; this is the sweep a vault that is only ever opened still needs.
std::size_t expire_skipped_keys(store::VaultStore& store);

// Writes a space-separated word phrase as a numbered grid, under `heading` and
// above `note`. It is used for both the 12-word recovery phrase and the
// generated vault passphrase, so the grid layout exists once and the two cannot
// drift apart.
//
// The wording is a parameter because the command line and the interface say it
// in different languages, and the grid itself -- which is the part that must
// not put a word in an ordinary std::string -- should exist once.
//
// The phrase arrives in a SecureString and must not leave it. The words are
// referred to as string_views into that buffer and streamed straight out, so
// no copy of a word is made that the caller cannot wipe -- which is exactly
// what building padded cells as std::string used to do. It is also why this
// writes to a stream rather than returning lines: a returned vector<string>
// would be that copy.
void print_word_grid(const SecureString& phrase, std::ostream& os,
                     std::string_view heading, std::string_view note);

}  // namespace ratchet::app

#endif  // RATCHET_APP_HPP
