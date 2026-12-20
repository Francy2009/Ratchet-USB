# Formal models

Symbolic (Dolev-Yao) models checked with [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/)
2.05. They are not part of the build and not run by CI. A symbolic model
treats every primitive as ideal: it checks the protocol logic, not the C++ or
Rust implementation, and not the primitives themselves.

## Files

| File | What it covers |
| --- | --- |
| `session.pv` | Session rules of `src/session.cpp`: one opening, one follow-up, a compromise and a healing DH step (forward and post-compromise secrecy, suite minimums, identity binding). The handshake is abstract. |
| `session-downgrade-bug.pv` | Mutation check for `session.pv`: the same rules with the suite binding and the minimum-suite comparison removed. ProVerif must find the downgrade. |
| `opening.pvl` | Library: the suite-4 opening of `src/x3dh.cpp` (X25519 DH1-DH3, ML-KEM-768 signed prekey, X-Wing combiner, Ed25519 + ML-DSA-65 prekey signatures, replay record), in the worst case with no one-time prekeys. |
| `opening-classical.pv` | Active classical attacker. |
| `opening-hndl.pv` | Record now, decrypt later: in phase 1 the attacker solves every discrete log and steals both vaults, after the ML-KEM signed prekey was rotated away. |
| `opening-hndl-no-rotation.pv` | The same, with the ML-KEM signed prekey still stored (vaults before rotation, audit finding R1). |
| `opening-quantum-active.pv` | Active attacker who can already solve discrete logs during the handshake. |

## Running

From the repository root:

```sh
proverif model/session.pv
proverif model/session-downgrade-bug.pv
proverif -lib model/opening model/opening-classical.pv
proverif -lib model/opening model/opening-hndl.pv
proverif -lib model/opening model/opening-hndl-no-rotation.pv
proverif -lib model/opening model/opening-quantum-active.pv
```

Each opening scenario finishes in well under a second.

## Expected results

A `RESULT ... is false` on a `not event(...)` or `not attacker(...)` line
means ProVerif exhibits a trace.

`session.pv` documents its own expected results in its header: every
`attacker(...)` and correspondence query is proved, and the two reachability
witnesses (`HonestDone`, `AcceptedHealed`) are false because ProVerif finds
their honest trace. `session-downgrade-bug.pv` gives `not
event(AcceptedOpening(hybrid)) is false`: without those two checks the
downgrade is found.

The opening scenarios give:

| Scenario | Secrecy of the opening | B accepts only what A sent | Injective (once) | Honest run reachable |
| --- | --- | --- | --- | --- |
| classical | **holds** | **holds** | false, see below | yes |
| hndl (with rotation) | **holds** | -- | -- | yes |
| hndl-no-rotation | attack (expected) | -- | -- | -- |
| quantum-active | **holds** | attack (expected) | -- | yes |

- **Injectivity.** ProVerif's trace runs two receives of the same opening
  concurrently, each checking the replay record before the other writes it.
  The program excludes this: `read_vault` takes an exclusive `flock` before
  reading and holds it until the save, so receives are serialised. The model
  therefore shows that the replay guard *depends* on that lock. A
  sequential responder (two receives in a row sharing the record) did not
  finish within ten minutes in the encoding tried; stateful proofs of this
  kind are what GSVerif or Tamarin are for. Serial replays are covered by
  `test/test_session.cpp`.
- **hndl-no-rotation** is the attack that ML-KEM signed-prekey rotation
  (`app::rotate_pq_signed_prekey`) removes.
- **quantum-active**: confidentiality holds because the initiator accepts
  the ML-KEM prekey only under a valid ML-DSA-65 signature; initiator
  authentication fails because it rests on classical DH1, as in Signal's
  PQXDH. Fixing it needs post-quantum initiator authentication, a protocol
  change.
- Every opening file with a proved property (classical, hndl,
  quantum-active) also contains a reachability witness
  (`event(Accepted(...))`, expected false = reachable), so a proof cannot hold
  just because the protocol never completes. The no-rotation file needs none:
  its result is a concrete attack trace.

## Mutation checks

The models distinguish secure from insecure variants. Run by hand on
2026-12-20 by editing `opening.pvl`:

- removing the initiator's ML-DSA-65 check makes secrecy fail in
  `opening-quantum-active.pv`;
- replacing the ML-KEM shared secret in the X-Wing combiner with a constant
  makes secrecy fail in `opening-hndl.pv`.

## Not covered

The ratchets after the opening (beyond the abstraction in `session.pv`),
group messages, key ids and suite negotiation, padding, and the card format.
A Tamarin model of the opening and DH ratchet remains TODO (see `AGENTS.md`).
