// How many messages does a Ratchet-USB conversation need before a compromise
// stops mattering?
//
// This is a measurement harness, not a unit test. It drives two real vaults
// through session::send / session::receive -- the same calls `send` and `recv`
// make, with the vendored Signal SPQR crate behind the Rust bridge -- on a
// delivery schedule that imitates blocks carried by hand: one person writes a
// few messages, the blocks travel, the other person pastes them (maybe out of
// order, maybe not all of them) and writes back.
//
// For every point t in the conversation it then asks: if an attacker copied
// the complete session state of both parties just before message t+1 was
// written, which is the first later message whose key the attacker can no
// longer derive?
//
//   * Post-quantum (SPQR): a message is out of reach once the SPQR chain key
//     it uses comes from an epoch whose ML-KEM key pair was sampled after the
//     compromise. Before that, the attacker either holds the decapsulation key
//     or the chain state that every key of the epoch derives from. Against an
//     attacker with a quantum computer the classical half adds nothing, so
//     this alone decides when the conversation heals.
//   * Classical (Double Ratchet): a message is out of reach once its ratchet
//     public key belongs to a key pair generated after the compromise.
//
// "Generated after the compromise" is read off observable facts only: the
// SPQR message carried in every v3 envelope announces its epoch and payload
// type in the clear (version byte, varint epoch, varint chain index, type
// byte), and the first header chunk of an epoch is emitted by the very send
// that samples that epoch's key pair (KeysUnsampled -> KeysSampled in
// third_party/spqr/src/v1/chunked/states.rs). A message labelled epoch E is
// encrypted with the chain keys of epoch E-1 (lib.rs: send_key(msg.epoch - 1)).
// The classical key pairs are timestamped by watching each session's dhs_pub
// change.
//
// The attacker model is deliberately the pessimistic one: full state of both
// sides, passive afterwards. With only one side compromised some epochs would
// heal earlier; an active attacker holding the state can do worse.
//
// Usage: spqr_heal [--runs N] [--seed S] [--csv FILE]
// Prints one summary line per scenario; --csv writes every (scenario, run, t)
// latency for re-analysis.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "ratchet/app.hpp"
#include "ratchet/bip39.hpp"
#include "ratchet/identity.hpp"
#include "ratchet/message.hpp"
#include "ratchet/prekey.hpp"
#include "ratchet/secure.hpp"
#include "ratchet/session.hpp"
#include "ratchet/store.hpp"
#include "ratchet/x3dh.hpp"

using namespace ratchet;

namespace {

struct Party {
  IdentitySigningSecretKey sk;
  IdentitySigningPublicKey pk{};
  store::VaultStore vault;
};

// What `init` produces: an identity, one signed prekey of each family and a
// pool of one-time prekeys.
Party make_party() {
  Party p;
  bip39::Entropy entropy;
  bip39::generate_entropy(entropy);
  derive_master_seed(entropy, p.vault.seed);
  derive_identity(p.vault.seed, p.sk, p.pk);
  p.vault.signed_prekeys.push_back(prekey::generate_signed_prekey(p.sk, 1));
  p.vault.next_spk_id = 2;
  p.vault.one_time_prekeys = prekey::generate_one_time_prekeys(1, 2);
  p.vault.next_otpk_id = 3;
  app::replenish_pq_prekeys(p.vault, 2);
  return p;
}

// `card` piped into `add`, followed by `trust`.
void introduce(const Party& from, Party& into) {
  const pq::MlDsaKeyPair pq_identity = derive_pq_identity(from.vault.seed);
  const std::string card_text = x3dh::export_hybrid_card(
      from.sk, from.pk, pq_identity, from.vault.signed_prekeys.back(),
      from.vault.one_time_prekeys, from.vault.pq_signed_prekeys.back(),
      from.vault.pq_one_time_prekeys);
  const x3dh::ImportedCard imported = x3dh::import_card(card_text);
  store::Contact contact;
  contact.alias = "peer";
  contact.identity_pub = imported.identity_pub;
  contact.verified = true;
  contact.minimum_suite = imported.card.maximum_suite;
  contact.card = imported.card;
  into.vault.contacts.push_back(std::move(contact));
}

uint64_t read_varint(const std::vector<uint8_t>& b, std::size_t& at) {
  uint64_t out = 0;
  for (int i = 0; i < 10 && at < b.size(); ++i) {
    const uint8_t byte = b[at++];
    out |= static_cast<uint64_t>(byte & 0x7F) << (7 * i);
    if ((byte & 0x80) == 0) return out;
  }
  throw Error("bad varint in SPQR message");
}

// Payload types from v1/chunked/states/serialize.rs.
enum : uint8_t { kNone = 0, kHdr = 1, kEk = 2, kEkCt1Ack = 3, kCt1Ack = 4,
                 kCt1 = 5, kCt2 = 6 };

struct SentRecord {
  int sender = 0;             // 0 = Alice (initiator), 1 = Bob
  int trip = 0;               // which hand-carried batch it travelled in
  uint64_t epoch = 0;         // SPQR epoch label on the wire
  uint8_t type = 0;           // SPQR payload type
  std::size_t block_bytes = 0;
  std::size_t spqr_bytes = 0;
  double ec_key_born = 0;     // when the sender generated its ratchet key pair
};

// A schedule is a list of trips. Each trip: who writes, how many messages,
// and which of them the recipient pastes, in what order (indices into the
// trip, possibly fewer than written).
struct Trip {
  int sender = 0;
  int count = 0;
  std::vector<int> delivered;
};

struct Scenario {
  std::string name;
  int messages = 0;  // stop once this many have been written
  std::function<Trip(int trip_index, std::mt19937_64& rng)> next_trip;
};

struct RunResult {
  std::vector<SentRecord> sent;
  std::map<uint64_t, int> epoch_sampled_at;  // epoch -> message index (1-based)
};

RunResult run(const Scenario& sc, std::mt19937_64& rng) {
  Party alice = make_party();
  Party bob = make_party();
  introduce(bob, alice);
  introduce(alice, bob);
  Party* parties[2] = {&alice, &bob};

  RunResult r;
  // Time: message m is written at time m; deliveries after it happen at
  // m + 0.5. A compromise "at t" copies the state just before message t+1 is
  // written, so anything born at time >= t+1 is out of the attacker's reach.
  std::array<std::optional<x25519::PublicKey>, 2> last_dhs;
  std::array<double, 2> dhs_born{0, 0};
  const auto watch = [&](int who, double now) {
    const store::VaultStore& v = parties[who]->vault;
    if (v.sessions.empty()) return;
    const x25519::PublicKey& pub = v.sessions[0].dhs_pub;
    if (!last_dhs[who] || *last_dhs[who] != pub) {
      last_dhs[who] = pub;
      // Bob's first dhs is his signed prekey, which predates everything.
      dhs_born[who] = (who == 1 && r.sent.empty()) ? 0 : now;
    }
  };

  for (int trip_index = 0; static_cast<int>(r.sent.size()) < sc.messages;
       ++trip_index) {
    Trip trip = sc.next_trip(trip_index, rng);
    Party& from = *parties[trip.sender];
    Party& to = *parties[1 - trip.sender];
    std::vector<std::string> blocks;
    for (int i = 0; i < trip.count; ++i) {
      const double now = static_cast<double>(r.sent.size() + 1);
      const std::string block =
          session::send(from.vault, from.sk, from.pk, 0, "x");
      watch(trip.sender, now);
      const message::Envelope env = message::decode(block);
      SentRecord rec;
      rec.sender = trip.sender;
      rec.trip = trip_index;
      rec.block_bytes = block.size();
      rec.spqr_bytes = env.spqr_message.size();
      std::size_t at = 1;  // skip the version byte
      rec.epoch = read_varint(env.spqr_message, at);
      (void)read_varint(env.spqr_message, at);  // chain index
      rec.type = env.spqr_message.at(at);
      rec.ec_key_born = dhs_born[trip.sender];
      r.sent.push_back(rec);
      if (rec.type == kHdr && !r.epoch_sampled_at.count(rec.epoch)) {
        r.epoch_sampled_at[rec.epoch] = static_cast<int>(r.sent.size());
      }
      blocks.push_back(block);
      if (static_cast<int>(r.sent.size()) >= sc.messages) break;
    }
    const double now = static_cast<double>(r.sent.size()) + 0.5;
    for (const int i : trip.delivered) {
      if (i >= static_cast<int>(blocks.size())) continue;
      session::receive(to.vault, to.sk, to.pk, blocks[static_cast<std::size_t>(i)]);
      watch(1 - trip.sender, now);
    }
  }
  return r;
}

// Latency, in messages written after the compromise, until the first message
// out of the attacker's reach; nullopt if none within the run.
struct Latencies {
  std::vector<std::optional<int>> pq, ec;
  std::vector<std::optional<int>> pq_trips;
};

Latencies analyse(const RunResult& r) {
  Latencies out;
  const int n = static_cast<int>(r.sent.size());
  const auto pq_fresh = [&](int m, int t) {
    const uint64_t key_epoch = r.sent[static_cast<std::size_t>(m - 1)].epoch - 1;
    if (key_epoch == 0) return false;  // the chain seeded by the handshake
    const auto it = r.epoch_sampled_at.find(key_epoch);
    return it != r.epoch_sampled_at.end() && it->second >= t + 1;
  };
  const auto ec_fresh = [&](int m, int t) {
    return r.sent[static_cast<std::size_t>(m - 1)].ec_key_born >= t + 1;
  };
  for (int t = 1; t < n; ++t) {
    std::optional<int> pq, ec, pq_trip;
    for (int m = t + 1; m <= n && (!pq || !ec); ++m) {
      if (!pq && pq_fresh(m, t)) {
        pq = m - t;
        pq_trip = r.sent[static_cast<std::size_t>(m - 1)].trip -
                  r.sent[static_cast<std::size_t>(t - 1)].trip;
      }
      if (!ec && ec_fresh(m, t)) ec = m - t;
    }
    out.pq.push_back(pq);
    out.ec.push_back(ec);
    out.pq_trips.push_back(pq_trip);
  }
  return out;
}

struct Stats {
  std::size_t n = 0, censored = 0;
  double mean = 0;
  int median = 0, p90 = 0, max = 0, min = 0;
};

Stats summarise(const std::vector<std::optional<int>>& xs) {
  Stats s;
  std::vector<int> v;
  for (const auto& x : xs) {
    if (x) v.push_back(*x); else ++s.censored;
  }
  s.n = v.size();
  if (v.empty()) return s;
  std::sort(v.begin(), v.end());
  double sum = 0;
  for (int x : v) sum += x;
  s.mean = sum / static_cast<double>(v.size());
  s.min = v.front();
  s.median = v[v.size() / 2];
  s.p90 = v[std::min(v.size() - 1, (v.size() * 9) / 10)];
  s.max = v.back();
  return s;
}

// A trip of `k` messages from `who`: each lost with probability `loss`
// (except the very first message, the opening, without which there is no
// session at all), the rest pasted in shuffled order if `shuffle`.
Trip make_trip(int who, int k, double loss, bool shuffle, bool first,
               std::mt19937_64& rng) {
  Trip t;
  t.sender = who;
  t.count = k;
  std::bernoulli_distribution lost(loss);
  for (int i = 0; i < k; ++i) {
    if (first && i == 0) { t.delivered.push_back(i); continue; }
    if (!lost(rng)) t.delivered.push_back(i);
  }
  if (shuffle) {
    // Keep the opening first: it has to arrive before anything else can.
    auto begin = t.delivered.begin();
    if (first && !t.delivered.empty()) ++begin;
    std::shuffle(begin, t.delivered.end(), rng);
  }
  return t;
}

int geometric_size(double mean, std::mt19937_64& rng) {
  // Geometric on {1, 2, ...} with the given mean.
  std::geometric_distribution<int> g(1.0 / mean);
  return 1 + g(rng);
}

}  // namespace

int main(int argc, char** argv) {
  init_sodium();
  int runs = 20;
  uint64_t seed = 20261223;
  std::string csv_path, trace;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--runs" && i + 1 < argc) runs = std::stoi(argv[++i]);
    else if (a == "--seed" && i + 1 < argc) seed = std::stoull(argv[++i]);
    else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
    else if (a == "--trace" && i + 1 < argc) trace = argv[++i];
    else {
      std::cerr << "usage: spqr_heal [--runs N] [--seed S] [--csv FILE] "
                   "[--trace SCENARIO]\n";
      return 2;
    }
  }

  std::vector<Scenario> scenarios;
  // --trace prints, for one run of the named scenario, every message written:
  // index, sender, SPQR epoch label and payload type. It is how the phases of
  // an epoch described in the comments above can be checked by eye.
  const auto fixed = [](std::string name, int messages, int ka, int kb,
                        double loss, bool shuffle) {
    return Scenario{std::move(name), messages,
                    [=](int i, std::mt19937_64& rng) {
                      const int who = i % 2;
                      return make_trip(who, who == 0 ? ka : kb, loss, shuffle,
                                       i == 0, rng);
                    }};
  };
  scenarios.push_back(fixed("ping-pong (1:1)", 800, 1, 1, 0, false));
  scenarios.push_back(fixed("trips of 2 (2:2)", 800, 2, 2, 0, false));
  scenarios.push_back(fixed("trips of 3 (3:3)", 800, 3, 3, 0, false));
  scenarios.push_back(fixed("trips of 5 (5:5)", 800, 5, 5, 0, false));
  scenarios.push_back(fixed("trips of 10 (10:10)", 1000, 10, 10, 0, false));
  scenarios.push_back(fixed("lopsided 5:1", 1800, 5, 1, 0, false));
  scenarios.push_back(fixed("lopsided 10:1", 3000, 10, 1, 0, false));
  scenarios.push_back(fixed("ping-pong, 20% lost", 1000, 1, 1, 0.2, false));
  scenarios.push_back(fixed("trips of 3, 20% lost", 1000, 3, 3, 0.2, false));
  scenarios.push_back(fixed("trips of 3, shuffled", 800, 3, 3, 0, true));
  scenarios.push_back(fixed("trips of 3, 20% lost + shuffled", 1000, 3, 3, 0.2, true));
  scenarios.push_back(fixed("trips of 3, 50% lost + shuffled", 1600, 3, 3, 0.5, true));
  scenarios.push_back(Scenario{
      "random trips (mean 2), 10% lost, shuffled", 1000,
      [](int i, std::mt19937_64& rng) {
        return make_trip(i % 2, geometric_size(2.0, rng), 0.1, true, i == 0, rng);
      }});
  scenarios.push_back(Scenario{
      "random trips (mean 4), 10% lost, shuffled", 1200,
      [](int i, std::mt19937_64& rng) {
        return make_trip(i % 2, geometric_size(4.0, rng), 0.1, true, i == 0, rng);
      }});
  // Only the newest block of each trip is pasted: the "I just copied the last
  // one" habit.
  scenarios.push_back(Scenario{
      "trips of 3, only last pasted", 1800,
      [](int i, std::mt19937_64&) {
        Trip t;
        t.sender = i % 2;
        t.count = 3;
        t.delivered = i == 0 ? std::vector<int>{0, 1, 2} : std::vector<int>{2};
        return t;
      }});
  scenarios.push_back(Scenario{
      "one-way (Alice only)", 600,
      [](int i, std::mt19937_64& rng) {
        return make_trip(0, 600, 0, false, i == 0, rng);
      }});

  std::ofstream csv;
  if (!csv_path.empty()) {
    csv.open(csv_path);
    csv << "scenario,run,t,pq_latency,ec_latency,pq_trips\n";
  }

  std::printf("%-44s %5s | %-30s | %-30s | %8s %9s %8s\n", "scenario", "runs",
              "PQ heal: mean/med/p90/max (cens)", "EC heal: mean/med/p90/max (cens)",
              "msg/ep", "PQ trips", "spqr B");
  std::mt19937_64 rng(seed);
  if (!trace.empty()) {
    static const char* kTypes[] = {"none", "hdr", "ek", "ek+ct1ack", "ct1ack",
                                   "ct1", "ct2"};
    for (const Scenario& sc : scenarios) {
      if (sc.name != trace) continue;
      const RunResult r = run(sc, rng);
      std::printf("msg,sender,trip,epoch,type,spqr_bytes,block_bytes\n");
      for (std::size_t m = 0; m < r.sent.size(); ++m) {
        const SentRecord& s = r.sent[m];
        std::printf("%zu,%s,%d,%llu,%s,%zu,%zu\n", m + 1,
                    s.sender == 0 ? "A" : "B", s.trip,
                    static_cast<unsigned long long>(s.epoch),
                    s.type < 7 ? kTypes[s.type] : "?", s.spqr_bytes,
                    s.block_bytes);
      }
      return 0;
    }
    std::cerr << "no scenario named '" << trace << "'\n";
    return 2;
  }
  for (const Scenario& sc : scenarios) {
    const bool deterministic =
        sc.name.find("lost") == std::string::npos &&
        sc.name.find("shuffled") == std::string::npos &&
        sc.name.find("random") == std::string::npos;
    const int n_runs = deterministic ? 1 : runs;
    std::vector<std::optional<int>> pq_all, ec_all, trips_all;
    double epochs = 0, msgs = 0, spqr_bytes = 0, sent_total = 0;
    for (int run_i = 0; run_i < n_runs; ++run_i) {
      const RunResult r = run(sc, rng);
      Latencies l = analyse(r);
      // Censoring near the end of a run says nothing about the protocol, only
      // that the run stopped: use the first half of the compromise points.
      // Runs are sized so that every one of those has its answer inside the
      // run whenever the scenario heals at all (the "cens" column shows it).
      const std::size_t keep = l.pq.size() / 2;
      for (std::size_t t = 0; t < keep; ++t) {
        pq_all.push_back(l.pq[t]);
        ec_all.push_back(l.ec[t]);
        trips_all.push_back(l.pq_trips[t]);
        if (csv) {
          csv << '"' << sc.name << "\"," << run_i << ',' << (t + 1) << ','
              << (l.pq[t] ? std::to_string(*l.pq[t]) : "") << ','
              << (l.ec[t] ? std::to_string(*l.ec[t]) : "") << ','
              << (l.pq_trips[t] ? std::to_string(*l.pq_trips[t]) : "") << '\n';
        }
      }
      for (const SentRecord& s : r.sent) {
        spqr_bytes += static_cast<double>(s.spqr_bytes);
      }
      sent_total += static_cast<double>(r.sent.size());
      // Epoch length: the distance between the sends that sampled the first
      // and the last key pair of the run, over the epochs in between.
      if (r.epoch_sampled_at.size() >= 2) {
        epochs += static_cast<double>(r.epoch_sampled_at.size() - 1);
        msgs += static_cast<double>(r.epoch_sampled_at.rbegin()->second -
                                    r.epoch_sampled_at.begin()->second);
      }
    }
    const Stats pq = summarise(pq_all);
    const Stats ec = summarise(ec_all);
    const Stats tr = summarise(trips_all);
    char pqs[64], ecs[64], per[16];
    std::snprintf(pqs, sizeof pqs, "%6.1f/%3d/%3d/%3d (%zu)", pq.mean, pq.median,
                  pq.p90, pq.max, pq.censored);
    std::snprintf(ecs, sizeof ecs, "%6.1f/%3d/%3d/%3d (%zu)", ec.mean, ec.median,
                  ec.p90, ec.max, ec.censored);
    if (epochs > 0) std::snprintf(per, sizeof per, "%.1f", msgs / epochs);
    else std::snprintf(per, sizeof per, "inf");
    std::printf("%-44s %5d | %-30s | %-30s | %8s %4.1f/%3d %8.1f\n",
                sc.name.c_str(), n_runs, pqs, ecs, per, tr.mean, tr.max,
                spqr_bytes / sent_total);
  }
  return 0;
}
