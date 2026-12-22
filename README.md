# Ratchet-USB

Languages: [Italiano](README.it.md) · **English**

[![Latest release](https://img.shields.io/github/v/tag/Francy2009/Ratchet-USB?label=version&color=blue)](https://github.com/Francy2009/Ratchet-USB/tags)
[![Software Heritage](https://archive.softwareheritage.org/badge/origin/https://github.com/Francy2009/Ratchet-USB/)](https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/Francy2009/Ratchet-USB)
<!-- swh-badge:start -->
[![SWHID](https://archive.softwareheritage.org/badge/swh:1:snp:cbb5b326623dda9d934a3df9e40b19355a2bb025/)](https://archive.softwareheritage.org/swh:1:snp:cbb5b326623dda9d934a3df9e40b19355a2bb025;origin=https://github.com/Francy2009/Ratchet-USB)
<!-- swh-badge:end -->

Ratchet-USB lets two people exchange encrypted messages without a dedicated
server. You write a message, copy the encrypted block the program prints, and
send that block through whatever channel you like. The recipient pastes it back
in to read it. The transport sees the block and when it was sent, but never the
message itself.

There is a full-screen terminal interface and an optional desktop app. Both
drive the same commands underneath, so it does not matter which one you use.

Your identity, contacts, and sessions live in an encrypted vault on a USB drive
or in a directory you choose. The drive itself is not a cryptographic key. The
vault file is protected by its passphrase, a random word phrase the program
generates and shows once when the vault is created. Someone who copies the file
can try to guess that passphrase without having the drive, so keep the words
safe and separate from the drive.

This is still a development version (`0.5.0-dev`). The post-quantum migration is
implemented, but it has not had an independent security review. See the
[migration status](docs/PQ-MIGRATION-STATUS.md) for completed and outstanding
checks, and the [threat model](docs/THREAT-MODEL.md) for its limits.

## Who this is for

The obvious case is somebody who could be hurt if a message is read. That is
what the design is built around, and it is also the case that applies to
almost nobody reading this. The everyday version is smaller and far more
common: now and then you have to send something that has no business sitting
in a chat forever.

**A password, an account number, a recovery phrase.** The office Wi-Fi, an
IBAN, a SIM's PIN, the code to the alarm, a wallet's seed words, the login to
something shared. These get typed into WhatsApp or email because nothing
easier is at hand, and then they stay: on two phones, in a cloud backup that
is usually not end-to-end encrypted, in a mailbox that gets exported whole the
next time somebody changes laptop. Encrypt it before it goes in and the copy
that outlives the conversation is worthless.

**An invoice that has to actually be from you.** Somebody gets into a
supplier's mailbox, changes the bank details, and sends the invoice on from
the real address, in the middle of a real thread. It works often enough to
have a name in every language, and small firms are the usual target because
nobody there has any way to check. This is not about secrecy at all: every
message is tied to the sender's identity key through the handshake, so a
fingerprint you checked once, out loud, over the phone, goes on answering
"is this really them" for every message after it.

**A channel that outlives your accounts.** A SIM swap, a convincing login
page, a session token lifted off a laptop: the account goes, and everything in
it becomes readable and, worse, writable in your name. Nothing here lives in
an account. There is no password to phish, no number to port, no session to
steal: the identity is a file on a drive, and the only way to have it is to
have the drive and the passphrase.

**Handing a secret to a colleague with nothing in the middle.** The usual
answer is a one-time link or a send-a-secret service. They work, and every one
of them routes the secret through a machine somebody else runs, on the promise
that it is deleted afterwards. Nothing is uploaded here: the ciphertext goes
down the chat you were already using, and the key never leaves the two drives.

This is not a replacement for Signal. Signal is better at being a messenger in
every way that matters for talking to people all day, and that is what it
should be used for. This is for the message that is not chat: the occasional
one carrying something worth more than the conversation around it, that you
would rather not hand to an account, a backup, or a company's continued good
behaviour.

## Using it

Run `ratchet-usb` without arguments to open the terminal interface. You can
create a vault, add a contact, verify their fingerprint, and exchange messages
using the keys shown on screen. The interface follows your system locale; use
`--lang it` or `--lang en` to choose explicitly. It locks after three minutes
of inactivity by default. Change that interval with `--idle-lock <seconds>`.
On the contact list, Space marks contacts for a group message and `g` writes to
them; the same list shows a `[x]` beside each marked contact.

If you would rather have a window, run `ratchet-gui`. It puts the same
operations behind Qt6 — choose the vault folder, unlock it, then work from the
contacts and messages tabs — and it runs `ratchet-usb` in the background rather
than reimplementing anything. It is built when Qt6 is installed and is included
in the AppImage; see [README-GUI.md](README-GUI.md).

The same steps are available as commands. A typical exchange looks like this:

```sh
ratchet-usb init
ratchet-usb card > my-card.txt
ratchet-usb add alice --card alice-card.txt
ratchet-usb trust alice
ratchet-usb send alice
ratchet-usb recv
```

After `init`, the program shows two different things, once each. The first is a
12-word recovery phrase; keep it separate from the drive. The phrase can
reconstruct your identity, but not your contacts, prekeys, or conversations.
The second is the vault passphrase, a random twelve-word phrase (132 bits of
entropy) that keys Argon2id. Write it down and type it back one word per line
when the vault asks; it is not the recovery phrase and cannot restore anything.
`passphrase` generates a new one and re-encrypts the same vault, keeping the
identity, contacts and sessions; the old passphrase stops working immediately.
A vault written by an earlier version is marked as password-protected and keeps
its original one-line prompt until you run `passphrase`, which moves it to the
word format. `add` imports a contact card. Before running `trust`, compare
Alice's fingerprint by phone, in person, or through another independent channel.
The program requires verification before sending or receiving messages.

With no text argument, `send` asks for a message or reads standard input. This
keeps the message out of your shell history. `recv` accepts a pasted encrypted
block. `contacts` shows your contacts and their session status. `card` produces
your shareable card. `unlock` opens the vault and refreshes prekeys when needed.
`anchor` can enroll a reference on the computer to detect restoration of an
older vault copy; you must enable it explicitly. `migrate` prepares a format
migration, and `migrate --commit` confirms it after checks. `remove` deletes a
contact together with its session and the ratchet keys in it; it cannot be
undone, and talking to that person again needs a fresh card.

Besides text, `send` can carry a file. `ratchet-usb send alice --file
documento.odt` encrypts the file through the same ratchet and prints the same
kind of block; in the terminal interface, press Ctrl-P while writing to type the
path. Any format works — a photo, a document, a spreadsheet — and the file is
never modified or copied elsewhere. On the other side, `recv` recognises the
block and offers to show the file in a temporary folder; the folder is opened in
your file manager and removed when ratchet-usb closes. A file whose extension
names something a desktop might run, such as `.desktop` or `.sh`, is refused.
The whole file travels inside the block, so the block grows with the file (about
a third larger once armoured), and one file may not exceed 4 MiB.

The interface also works with the system clipboard: press `y` on a card or a
message block to copy it, and `Ctrl-V` to paste the clipboard into a text field.
Neither has to pass through a terminal selection.

For more than one recipient, `ratchet-usb group-send --to alice --to bob`
encrypts text or a file (`--file <path>`) once under a random content key and
wraps that key for each member through the 1:1 session you already have with
them. Every member receives the same block; `recv` finds the wrapper addressed
to the local vault and decrypts the shared content. At least two `--to` aliases
are required, and each contact must be verified first. Each wrapper is sealed
to its member's identity key under a fresh ephemeral, so the inner 1:1 ratchet
header is not on the wire and cannot link a member to earlier traffic. The
block is signed with the sender's identity key, so a member cannot re-encrypt
the shared body and pass it off as the sender's. The block shows how many
members there are, but not their
identities; it does carry the sender's identity key in the clear, so anyone
with the sender's contact card can link the block to them, just as a 1:1
envelope's sender hash links to the same key.
Some messages should not sit around. `send --ttl 24h` (also `1h` and `7d`)
and `send --burn` mark a message ephemeral -- the same flags work on
`group-send`. The mark rides inside the encrypted text, so it is authenticated
and the expiry value never appears in cleartext; the four-byte header still
lengthens the plaintext, so at a padding-bucket boundary (128, 256, 512, 1024,
2048 bytes, then 1024-byte increments) an observer who already knows the body
length can tell an ephemeral message from an ordinary one, though not which
bucket it carries.
Enforcement is receiver-side and best-effort. Only the desktop GUI keeps time:
it starts a timer when the receive dialog opens -- not when the message was
sent, so a message opened days later stays visible for the full TTL from that
moment -- and wipes what it showed when the timer fires. The terminal
interface and the CLI only add a note: `recv` prints the plaintext to stdout
and nothing stops displaying or wipes it afterwards, so a redirected file or
the scrollback keeps it. `--burn` is the same kind of hint, asking for a
single reading instead of a duration (the two combine). This is best-effort,
not revocation: it stops later exposure, not screenshots, copies, or a
modified client. The vault keeps no message history, so there is nothing to
delete afterwards, only something to stop displaying. A client from before
this existed shows the message with the mark visible instead of refusing it.
Older clients cannot open ephemeral files and may display the framed bytes as
text; avoid sending ephemeral files to recipients using older clients.
In the terminal interface, Space marks a contact for a group and `g` writes to
the marked contacts. The desktop GUI offers the same with recipient chips:
pick a contact, press Aggiungi, repeat; one recipient sends 1:1, two or more
send a group message.

If standard output cannot accept a generated block, the block is written beside
the vault as `vault.bin.outbox`; `ratchet-usb outbox` asks for the vault
passphrase, checks that the block belongs to the saved vault state, prints it
again and removes the file. A new send is refused until the pending block is
exported or deleted.

Deleting an undelivered opening can leave the sender with a session the
recipient never established. Prefer exporting with `outbox` and delivering
the exact block. If it was lost, reset that contact with `reset-session
<alias>` (confirm `RESET`) before sending a fresh opening: the recipient never
saw the opening, so they have no session to replace. Do not reset a contact
whose session was already established -- their side still holds a confirmed
session and `recv` refuses to replace it with an opening, so the reset would
break the pair instead of repairing it. A lost message on an established
session is not fatal either: the next one decrypts normally and the receiver
keeps the skipped key. If an established pair really has to start over, both
sides reset. A group block can be an opening for one member and an ordinary
message for another, so reset only the members whose opening was in the lost
block. Resetting discards pending and skipped message keys.

The program tries to find a removable drive. If detection is unsuitable for
your setup, pass `--usb-path <directory>` to commands or set `RATCHET_USB_PATH`.

## Installing

### AppImage

Each release tag (`v*`) publishes a self-contained
`Ratchet-USB-x86_64.AppImage` under
[Releases](https://github.com/Francy2009/Ratchet-USB/releases). It bundles the
CLI, the optional Qt GUI, and every library they need, so nothing has to be
installed:

```sh
chmod +x Ratchet-USB-x86_64.AppImage
./Ratchet-USB-x86_64.AppImage          # opens the GUI
./Ratchet-USB-x86_64.AppImage card     # runs a CLI subcommand
```

Those tags are pre-releases: development builds, not production-approved
releases. The GUI itself is documented in [README-GUI.md](README-GUI.md).

### Verifying downloads

Release assets are signed with [minisign](https://jedisct1.github.io/minisign/).
The public key lives in the repository at [`ci/minisign.pub`](ci/minisign.pub):

```
RWSc8TG7Yiu1VRTzI7/Nrx2OobosPlf2ju6yKAnYEbX5fO8Nb8wseNTY
```

Download `Ratchet-USB-x86_64.AppImage`, `SHA256SUMS` and the two `.minisig`
files into the same directory, then check the checksum and the signatures:

```sh
minisign -Vm SHA256SUMS -p ci/minisign.pub
sha256sum -c SHA256SUMS
minisign -Vm Ratchet-USB-x86_64.AppImage -p ci/minisign.pub
```

`sha256sum -c` expects the AppImage next to `SHA256SUMS`. If you are not in a
clone, save the key line above as `minisign.pub` and pass `-p minisign.pub`.
minisign 0.11 or newer can verify these signatures.

### From source

Linux is the supported system. You need a C++20 compiler, CMake 3.16 or newer,
libsodium, OpenSSL 3.5 or newer, Rust 1.88 or newer, and Cargo. `setup.sh`
proposes packages for dnf, apt, pacman, or zypper before installing them.

Keep the system cryptography libraries updated. CI checks OpenSSL 3.5.9 and
libsodium 1.0.22; a local build may link other installed versions.

```sh
./setup.sh
```

The script builds the program, runs its tests, and installs the executable in
`~/.local/bin`. To build without installing:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Every release is tagged, so `git checkout <tag>` gets you a fixed version
instead of whatever `main` happens to be that day. The vault and message
formats are not frozen yet, and both ends of a conversation have to run the
same one. Prefer the signed AppImage above, or build from the tag; a
distribution that packages this links its own libsodium.

Use `./setup.sh --no-deps` to skip system package installation when dependencies
are already present. macOS and Windows are not supported. The program uses
terminal and filesystem functions specific to Linux.

## What happens to a message

Each identity has an Ed25519 key and an ML-DSA-65 key. A contact card contains
the public keys, X25519 and ML-KEM-768 prekeys, and signatures covering the
card. The first message uses a hybrid X25519 and ML-KEM-768 handshake. Both
participants derive state for a classical Double Ratchet and for Signal's
Sparse Post Quantum Ratchet, called SPQR.

For every subsequent message, each ratchet produces a key. The program
combines the two keys to encrypt the text. The SPQR message, classical header,
and handshake fields are authenticated together with the ciphertext. Session
state advances only after authentication succeeds. The session and SPQR state
are saved in the encrypted vault.

Earlier hybrid cards that advertise only suite 2 keep their original message
format. An established session does not change protocol while it is active.
New cards advertise suite 4: Triple Ratchet with the X-Wing handshake
combiner. Suite 3 cards keep the previous combiner. Ratchet-USB does not use
Signal's message format and cannot exchange messages with the Signal app.
The formats are described in [docs/WIRE-V3.md](docs/WIRE-V3.md).

## Security limits

You must verify a contact's fingerprint. A signed card proves that its fields
belong to one identity; it does not prove that the identity belongs to the
person you intend to reach. A compromised computer can read passphrases and
messages while the program is open. The transport channel can observe timing
and the parties communicating. The Rust SPQR bridge wipes and best-effort locks
the secret buffers it hands back to C++, but the vendored crate still works in
ordinary heap allocations while it runs, so immediate erasure of every copy is
not guaranteed. Older copies of the vault may also remain on the physical
storage of a USB drive after a save.

Local tests cover complete conversations, out-of-order messages, replays,
altered data, and compatibility with the earlier suite. An independent
cryptographic review and longer fuzzing are still needed. Do not use this
development version as the sole protection for high-risk communications.

Opening a received file writes its decrypted bytes to a private folder on the
host and removes that folder when the program closes, but the file is plaintext
on the host until then.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and detailed limits.

## Project history

These tags are published as GitHub pre-releases. They mark development steps.
They are not production-approved releases.

| Tag | Step |
| --- | --- |
| `milestone/pq-hybrid` | Hybrid handshake and cards before SPQR integration. |
| `milestone/spqr-license` | SPQR sources and combined AGPL license. |
| `milestone/spqr-bridge` | Tested connection between C++ and the Rust library. |
| `milestone/triple-ratchet` | Triple Ratchet messages, sessions, and persistence. |
| `milestone/pq-migration-docs` | Pinned Rust build and migration documentation. |
| `milestone/local-verification` | Parser fix and local migration checks. |
| `v0.5.0-dev` | Development snapshot from the first pre-release publication. It stays on that commit. |
| `milestone/linux-only` | macOS removed from the program, CI, and documentation. |
| `milestone/suite-4-xwing` | Suite 4 X-Wing handshakes for new cards, HMAC on new rollback anchors, and a ProVerif session model. |
| `milestone/file-sharing` | Encrypted file sharing, the system clipboard, and received files opened in a temporary folder that is removed on exit. |

Inspect a step with `git show milestone/triple-ratchet`, or compare two with
`git diff milestone/pq-hybrid milestone/triple-ratchet`. The tags are on the
[releases page](https://github.com/Francy2009/Ratchet-USB/releases), and each
new `v*` tag also gets an AppImage attached.

## License and dependencies

The combined distribution that includes Signal SPQR is under
[AGPL-3.0-only](LICENSE). The original Ratchet-USB code was published under
MIT; its text remains in [LICENSE-MIT](LICENSE-MIT). Component provenance and
licenses are documented in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The software comes without a
warranty.
