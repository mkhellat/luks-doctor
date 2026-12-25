# Scoping GPU offload (hashcat / John the Ripper)

> **Status: design/scoping document, not a decision to build.** This doc
> exists to turn the roadmap's "integrate with GPU-accelerated tools"
> item into a concrete, evidence-backed analysis. It reaches a
> recommendation; it does not begin an implementation.

The roadmap lists integrating with `hashcat` or John the Ripper for
searches larger than a CPU-bound `cryptsetup open --test-passphrase`
loop can cover in reasonable time. The companion rewrite analysis
([`c-rust-rewrite-scoping.md`](c-rust-rewrite-scoping.md)) established,
by measurement, that distributing work across GPUs or separate hosts is
the *only* remaining lever once a search is too large for one CPU — so
if any larger-search path is worth building, this is it.

This document asks whether that path actually works for the volumes
luks-doctor is built for. The short answer is **no, not today, not for a
default LUKS2 volume** — and the reason is specific and verifiable, not
a matter of effort.

## 1. The modes, stated correctly

Most "crack LUKS with hashcat" material online is about **LUKS1**, and
it does not transfer to LUKS2. The precise situation (verified against
hashcat v7.0.0 source):

- **`hashcat -m 14600` is LUKS1 only.** Its module is named
  "LUKS v1 (legacy)" and its parser rejects any header whose version is
  not 1
  ([`module_14600.c`](https://github.com/hashcat/hashcat/blob/v7.0.0/src/modules/module_14600.c)).
  It reads the LUKS1 image directly. It will not touch a LUKS2 header.
- **`hashcat -m 34000` is generic Argon2, not LUKS2.** Its module is
  named "Argon2", category "Generic KDF"
  ([`module_34000.c`](https://github.com/hashcat/hashcat/blob/v7.0.0/src/modules/module_34000.c));
  it accepts `$argon2id$v=19$m=…,t=…,p=…$salt$digest` lines and checks a
  candidate by computing that Argon2 digest. It has **no LUKS parsing**.
  The v7.0.0 release notes say explicitly that for "real-world Argon2
  cracking, regardless of type, use the new hash-mode 34000," and that
  Argon2 support is what "enable[s] the hashcat community to create
  plugins for LUKS2"
  ([release notes](https://github.com/hashcat/hashcat/blob/v7.0.0/docs/releases_notes_v7.0.0.md))
  — i.e. LUKS2 is something to be *built on top of* mode 34000, not mode
  34000 itself.

So out of the box, hashcat v7.0.0 cracks LUKS1 (mode 14600) and raw
Argon2 digests (mode 34000). Neither is a LUKS2 keyslot cracker.

## 2. Why generic Argon2 (34000) cannot verify a LUKS2 passphrase

Verifying a LUKS2 passphrase is not "run Argon2 and compare." The
userspace unlock path
([`master-key-lifecycle.md#userspace-unlock-path`](master-key-lifecycle.md#userspace-unlock-path))
is: run the keyslot KDF (Argon2id) to derive a key, **AF-merge** the
decrypted keyslot area to recover the candidate master key, then check
that candidate master key against the **keyslot digest** stored in the
header. The Argon2id output is only the first of three steps.

Mode 34000 performs the first step and stops: it computes an Argon2
digest and compares it to a digest you supply. For a LUKS2 keyslot there
*is* no such standalone Argon2 digest to compare against — the thing that
proves a passphrase is the master-key digest after AF-merge. A mode that
does raw Argon2 therefore has nothing LUKS2-correct to check, and will
not tell you whether a passphrase opens the volume.

## 3. The extraction tool confirms the gap

hashcat ships `tools/luks2hashcat.py`. Its LUKS2 path emits a single
`$luks$2$…` line containing the KDF type, AF hash, cipher parameters, the
`m=…,t=…,p=…` Argon2 parameters, the keyslot salt, the encrypted AF data,
and a 512-byte sample of data segment 0 — but **no keyslot digest**
(verified by reading
[`luks2hashcat.py`](https://github.com/hashcat/hashcat/blob/v7.0.0/tools/luks2hashcat.py)
at v7.0.0). The script also names **no hashcat mode** that consumes this
`$luks$2$` line.

In other words: the extraction tool produces a record that *describes* a
LUKS2 keyslot but omits the one field (the digest) a verifier needs to
confirm a passphrase, and points at no module that reads it. On the
sources that could be read, there is no shipped hashcat module that takes
the `$luks$2$` format and verifies candidates against a real LUKS2
keyslot. A workflow like

```
luks-doctor --emit-candidates … | hashcat -m <mode> -a 0 luks2.hash
```

cannot be recommended, because there is no `<mode>` confirmed to complete
the LUKS2 verification.

### What stays unverified

Two gaps could not be closed from the reachable sources, and the
recommendation is written so as not to depend on either:

- The hashcat.net example-hashes wiki (the canonical full mode list) was
  unreachable (the fetch proxy refused it), so "no built-in LUKS2 mode in
  v7.0.0" rests on the module directory and release notes, not on the
  wiki. If a later hashcat release adds a LUKS2-aware module, §4's
  recommendation should be revisited.
- John the Ripper: the jumbo tree listing was truncated before the "l"
  entries, so a `luks2john` / LUKS2 format could be neither confirmed nor
  ruled out. JtR is known to have a LUKS1 test (hashcat's 14600 benchmark
  count is cited as "equal to jtr -test"), but its LUKS2/Argon2id support
  is unconfirmed here. This should be checked directly before any JtR
  handoff is considered.

## 4. Even if it worked, the speedup is modest for Argon2id

Suppose a LUKS2-aware GPU module existed. For a **default LUKS2 (Argon2id)**
volume the GPU advantage is far smaller than the LUKS1/pbkdf2 numbers
people cite. From [`kdf-comparison.md`](kdf-comparison.md): hashcat
7.0.0's own Argon2 benchmark shows an RTX 4090 at ~1703 H/s against a
Ryzen 9 9900X at ~92–109 H/s — roughly **15–18× faster**, not the
orders of magnitude seen for pbkdf2. The reason is the same one the
parallelism spike found: Argon2id is memory-hard, which blunts GPUs and
ASICs by design. A GPU helps a genuinely large dictionary or mask run; it
does not rescue a brute force that was hopeless on CPU.

## 5. Fit with what luks-doctor is for

luks-doctor is a **near-miss** recovery aid: `recover-passphrase`
searches an edit-distance neighbourhood (hundreds to a few thousand
candidates — [`passphrase-recovery.md`](passphrase-recovery.md)), and
`recover-dictionary` applies a handful of transforms per word
(~175/word — [`dictionary-recovery.md`](dictionary-recovery.md)). These
searches are *small*. At ~2 s/candidate on CPU, a few hundred candidates
finish in minutes. For a search that small, GPU offload is pure
overhead — header extraction, mode caveats, kernel startup — to replace a
CPU loop that was never the bottleneck.

GPU offload only becomes relevant once a user has abandoned the near-miss
premise and is running a genuinely large dictionary or mask attack. At
that point they are no longer really using this tool; they are running
`hashcat` or John the Ripper directly, which is the right tool for that
job. luks-doctor's deliberate scope
([`CLAUDE.md`](../CLAUDE.md), README) is to stay the small, auditable,
near-miss aid and *not* grow into a cracker.

## 6. Recommendation

**Do not build a hashcat/John handoff for default LUKS2 volumes. Document
the reality instead.**

1. **No handoff today.** There is no confirmed hashcat module that
   verifies a candidate against a LUKS2 Argon2id keyslot end-to-end
   (AF-merge + digest). Generic Argon2 (mode 34000) does not, and the
   `luks2hashcat.py` output carries no digest and targets no named mode
   (§2, §3). A `--emit-candidates | hashcat` feature would be a handoff to
   a verification step that does not exist, so it must not be built on
   this basis.
2. **If offloading is wanted anyway, the verification has to stay here.**
   The only honest "GPU" story for LUKS2 today would be: generate
   candidates with GPU-friendly tooling, but verify each with
   `cryptsetup open --test-passphrase` (what this tool already does) — in
   which case the KDF cost, not candidate generation, remains the bound,
   and §4 (and the rewrite doc) already show that bound dominates. There
   is no speed win to collect.
3. **Where a user with a genuinely large search should go.** For LUKS1
   volumes, `hashcat -m 14600` is real and fast. For large
   dictionary/mask attacks generally, use `hashcat` or John the Ripper
   directly; luks-doctor's candidate generators can *feed* a wordlist to
   them, but luks-doctor should not wrap or reimplement them.
4. **Revisit only on a concrete trigger:** a hashcat (or JtR) release
   that ships a LUKS2-aware module which performs the full keyslot
   verification, or confirmation of a `luks2john` LUKS2 format (§3). Until
   then this item stays scoped-but-unbuilt, like the C/Rust rewrite.

The guiding principle matches the rewrite analysis: luks-doctor's value
is a *comprehensible* near-miss recovery tool. GPU offload neither fits
the searches it is for nor has a working LUKS2 verification path to plug
into — so the right move is to document that clearly, not to ship a
handoff that cannot verify a passphrase.

## See also

- [`c-rust-rewrite-scoping.md`](c-rust-rewrite-scoping.md) — the
  companion analysis; §2a's parallelism measurement is why GPU/separate-host
  distribution is the only remaining speed lever considered here.
- [`kdf-comparison.md`](kdf-comparison.md) — the GPU-vs-CPU Argon2id
  benchmark figures cited in §4, and the LUKS1 hashcat numbers.
- [`master-key-lifecycle.md#userspace-unlock-path`](master-key-lifecycle.md#userspace-unlock-path)
  — the AF-merge + digest verification that generic Argon2 cannot do.
- `README.md` (Roadmap) — the originating item.
