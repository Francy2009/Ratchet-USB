# Formal models

Symbolic (Dolev-Yao) models checked with [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/)
2.05. They are not part of the build and not run by CI. A symbolic model
treats every primitive as ideal: it checks the protocol logic, not the C++ or
Rust implementation, and not the primitives themselves.

## Files

| File | What it covers |
| --- | --- |
| `session.pv` | Session rules of `src/session.cpp`: one opening, one follow-up, a compromise and a healing DH step (forward and post-compromise secrecy, suite minimums, identity binding). The handshake is abstract. |
| `session-downgrade-bug.pv` | Regression model of a past downgrade bug. |
| `opening.pvl` | Library: the suite-4 opening of `src/x3dh.cpp` (X25519 DH1-DH3, ML-KEM-768 signed prekey, X-Wing combiner, Ed25519 + ML-DSA-65 prekey signatures, replay record), in the worst case with no one-time prekeys. |
| `opening-classical.pv` | Active classical attacker. |
| `opening-hndl.pv` | Record now, decrypt later: in phase 1 the attacker solves every discrete log and steals both vaults, after the ML-KEM signed prekey was rotated away. |
| `opening-hndl-no-rotation.pv` | The same, with the ML-KEM signed prekey still stored (vaults before rotation, audit finding R1). |
| `opening-quantum-active.pv` | Active attacker who can already solve discrete logs during the handshake. |

## Running

From the repository root:

```sh
proverif model/session.pv
proverif -lib model/opening model/opening-classical.pv
proverif -lib model/opening model/opening-hndl.pv
proverif -lib model/opening model/opening-hndl-no-rotation.pv
proverif -lib model/opening model/opening-quantum-active.pv
```

Each opening scenario finishes in well under a second.

## Expected results

A `RESULT ... is false` on a `not event(...)` or `not attacker(...)` line
means ProVerif exhibits a trace. The opening scenarios give:

| Scenario | Secrecy of the opening | B accepts only what A sent | Injective (once) |
| --- | --- | --- | --- |
| classical | **holds** | **holds** | false, see below |
| hndl (with rotation) | **holds** | -- | -- |
| hndl-no-rotation | attack (expected) | -- | -- |
| quantum-active | **holds** | attack (expected) | -- |

- **Injectivity.** ProVerif's trace runs two receives of the same opening
  concurrently, each checking the replay record before the other writes it.
  The program excludes this: `read_vault` takes an exclusive `flock` before
  reading and holds it until the save, so receives are serialised. The model
  therefore shows that the replay guard *depends* on that lock. A sequential
  responder with mutable state does not terminate in ProVerif; it would need
  GSVerif or Tamarin. Serial replays are covered by `test/test_session.cpp`.
- **hndl-no-rotation** is the attack that ML-KEM signed-prekey rotation
  (`app::rotate_pq_signed_prekey`) removes.
- **quantum-active**: confidentiality holds because the initiator accepts
  the ML-KEM prekey only under a valid ML-DSA-65 signature; initiator
  authentication fails because it rests on classical DH1, as in Signal's
  PQXDH. Fixing it needs post-quantum initiator authentication, a protocol
  change.
- The classical and quantum-active files also contain a reachability witness
  (`event(Accepted(...))`, expected false = reachable) so their proved
  properties cannot hold just because the protocol never completes.

## Mutation checks

The models distinguish secure from insecure variants. Run by hand on
2026-12-19 by editing `opening.pvl`:

- removing the initiator's ML-DSA-65 check makes secrecy fail in
  `opening-quantum-active.pv`;
- replacing the ML-KEM shared secret in the X-Wing combiner with a constant
  makes secrecy fail in `opening-hndl.pv`.

## Not covered

The ratchets after the opening (beyond the abstraction in `session.pv`),
group messages, key ids and suite negotiation, padding, and the card format.
A Tamarin model of the opening and DH ratchet remains TODO (see `AGENTS.md`).
