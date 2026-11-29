# Why it is shaped this way

<sup>[日本語](ja/rationale.md)</sup>

The README says what this is and how to use it. This says why those choices were made.
What is where is in [../ARCHITECTURE.md](../ARCHITECTURE.md); where it has been run is in
[everywhere.md](everywhere.md).

## Why two modules

The parser is the most complex code in a signer that reads bytes an attacker chose. Isolating it
means that compromising it does not reach the key: it is not in the same module, and the module it
is in cannot call anything.

What stops a compromised parser lying about the transaction is not the sandbox but the plan. The
signer re-derives every key itself, decides for itself what is change, computes the fee itself, and
builds every string it displays from the plan's bytes. **It then refuses to sign anything but the
plan it was shown**, by requiring the SHA-256 to match. So a malicious parser can make the signer
sign what it displayed, but it cannot display one transaction and sign another.

## What this is for

Bitcoin lets users verify the rules and transactions for themselves. Signing software is harder to
inspect: it handles the keys and decides what to sign, and few users can review all of its code.

**bitwasm-signer aims to make a signer easier to verify in two ways.**

**No host imports; pinned build tools.** Both modules have zero imports. The build uses no package
manager, and the toolchain is pinned by version and hash. `parser.wasm` is built from four C
files.

> Pinning makes builds reproducible and identifies the dependencies. It does not make an unaudited
> dependency safe; those dependencies still need review.

**The same module across platforms.** The same wasm file runs on a microcontroller with no OS, in a
browser, on Android and on iOS. Running it in several runtimes checks whether they produce the same
output. A fix to the shared module applies wherever that version is used; runtime and host bugs still
need their own fixes.

The [platform diagram](everywhere.md) lists where the modules have run and what those runs checked.

## Why not libwally-core

[libwally-core](https://github.com/ElementsProject/libwally-core) is the alternative this is most
often measured against: an independent implementation of the same primitives, maintained by
Blockstream and used in production by Green and Jade. It is also the second oracle for this signer's
seed and key layer (`make check-wally-diff`).

**It is not an argument about size.** libwally 1.6.1 was built for a bare-metal Cortex-M33 and
measured on the work a signer actually does — parse a PSBT, read the amounts and an address for each
output, sign, serialize — with every allocation routed through an arena installed with
`wally_set_operations`. The RAM figures are from a wasm32 build, which has the 4-byte pointers an
RP2350 has, so the structures are the size they would be on the device:

| | peak live | arena, no reuse |
|---|---:|---:|
| 1 P2WPKH input (a 279-byte PSBT) | 1.9 KB | 2.6 KB |
| 10 P2WPKH inputs with their previous transactions (2,355 bytes) | 12.6 KB | 19.0 KB |
| 10 P2TR key-path inputs (1,649 bytes) | 10.4 KB | 15.8 KB |
| 10 inputs of a 2-of-3 P2WSH (4,041 bytes) | 13.0 KB | 20.4 KB |

Every input was signed in each case, so these are the figures for the whole job and not for an
early return.

Built `-Os` for a Cortex-M33 and linked with `--gc-sections`, that parse-and-sign path is 95 KB of
flash and 0.4 KB of static RAM, with secp256k1's precomputed tables reduced
(`ECMULT_WINDOW_SIZE=2`, `ECMULT_GEN_KB=2`; the library defaults put 1.2 MB of tables in flash
instead of 62 KB). For comparison, this signer's own C compiles to 88 KB for the same target.

**So libwally would fit on the device this runs on, and the reasons are elsewhere.** Two of them are
properties of how the code is split rather than of any function in it, so a library of primitives
cannot supply them:

- **the parser cannot reach the key.** Linked into one program, the code that reads bytes an
  attacker chose shares an address space with the key material. That boundary is
  [why there are two modules](#why-two-modules).
- **the signer refuses anything but the plan it was shown.** It re-derives every key, decides for
  itself what is change, and requires the plan's SHA-256 to match what it displayed. That is a
  property of the two modules together, not of a signing function.

The third is the build: the same wasm file runs on a microcontroller, in a browser, on Android and
on iOS. libwally means a native build for each — JNI or the NDK, an XCFramework — which is what the
[README](../README.md) says this avoids.

## What you can check

| | |
|---|---|
| **no imports** | neither module can call a host function — no clock, no network, no syscalls. Verified in CI, not merely intended |
| **memory cannot grow** | built with `--no-growable-memory`, so neither can take more of the host's memory than it declared |
| **a pinned feature set** | [Lime1](https://github.com/WebAssembly/tool-conventions/blob/main/Lime.md), enforced at link time, so a dependency cannot quietly widen what a runtime must support |
| **reproducible** | macOS arm64 and Linux x86_64 give the same bytes from a toolchain pinned by version and by hash |
| **the same answers as Bitcoin Core** | 37 PSBTs agree on the parse, and 8 signatures are byte-identical, ECDSA and Schnorr alike |
| **host libraries that agree** | the signer's JavaScript, Kotlin and Swift libraries, required to produce identical output byte for byte. CI checks JavaScript and Kotlin; Swift needs 6.3 and is checked on macOS |
| **no package manager** | no npm, no Gradle, no pip. Python appears only in build and check scripts that use its standard library; everything else is C, JavaScript, Kotlin or Swift with its tools pinned by hash |

## What is tested

| | |
|---|---|
| the parser | 529 PSBT vectors including Bitcoin Core's own `rpc_psbt.json`, 1,174 UR checks against Blockchain Commons' reference values, continuous fuzzing, a pinned set of exports |
| the signer | the same checks from each of the three host libraries, with the signatures required to equal what the native implementation produced, byte for byte |
| both | the shape of the output (`make check-wasm`), and that every structure offset in both specifications and all three host libraries equals what C says it is (`make check-layout`) |

Signing is deterministic — ECDSA grinds for a low R as Bitcoin Core does, and Schnorr passes a zero
`aux_rand` — so "the same signature" means identical bytes, not merely another valid one. That is
what lets a browser reproduce a hardware signer's output exactly. P2WSH multisig keeps it: each
cosigner makes its own ECDSA signature. **It has to be revisited before MuSig2 or FROST**, where
[BIP340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) says deterministic nonces are unsafe.
