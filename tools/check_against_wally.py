"""Differential test against libwally-core.

Bitcoin Core decides what a PSBT means, so `check-core-diff` is the better oracle there. What Core
has no RPC for is the layer below: a mnemonic, the seed it stretches to, a BIP32 serialization, a
BIP85 child, a BIP137 message signature. That layer is `signer/bip39.c`, `bip32.c`, `bip85.c`,
`seedqr.c`, `sha512.c` and `ripemd160.c` — hand-written here, and until now checked only against
published vectors and this repository's own expectations.

libwally-core is an independent implementation of the same specifications, used in production by
Blockstream Green and Jade. It is the second opinion for that layer, and nothing more: it is not a
dependency of either module, it is not built into anything, and it is only ever asked the same
questions as signer.wasm so that the answers can be compared.

  python3 tools/check_against_wally.py <signer.wasm>
"""

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer" / "hosts" / "python"))

import wallycore as wally  # noqa: E402

from bitwasm_signer import Signer  # noqa: E402

H = 2**31
# BIP39's own vectors, plus one with a passphrase: 12, 18 and 24 words, and entropy that is not all zero
SEEDS = [
    ("abandon " * 11 + "about", ""),
    ("abandon " * 17 + "agent", ""),
    ("abandon " * 23 + "art", ""),
    ("legal winner thank year wave sausage worth useful legal winner thank yellow", "TREZOR"),
    ("zoo " * 23 + "vote", "p4ssphr4se"),
]
# ours at m/48'/0'/0'/2' with the cosigners parser/tools/gen_vectors.py uses, as dump.py registers it
MULTISIG_KEYS = [
    "[73c5da0a/48h/0h/0h/2h]xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf/<0;1>/*",
    "[3f635a63/48h/0h/0h/2h]xpub6FHZCoNb3tg3o1GAJQxSwgFNF8mLRtTk2GgkF7n5rwzoxBhUEdFWa8cyZRHqytAzKZWsKz8627cQEMCCfR5GDSv6yXegqirpgDUX41Pxybr/<0;1>/*",
    "[b8688df1/48h/0h/0h/2h]xpub6FQya7zGhR92kacYsNnjreouvnHJMpXYsUXnW6NJJAJRCKsa26TzDy4LdnGhEurr3d6y1J8PJ7EEMKQp74XTqYvmGJNogYXSKDszYHtF8mX/<0;1>/*",
]
# BIP137's header for a compressed key, which is what libwally returns; the signer adds the script type's offset
WALLY_HEADER_BASE = 31
MSG_HEADER = {44: 31, 49: 35, 84: 39}

passed = failed = skipped = 0


def skip(name, why):
    global skipped
    print(f"skip {name} ({why})")
    skipped += 1


def eq(name, ours, theirs):
    global passed, failed
    if ours == theirs:
        print(f"ok   {name}")
        passed += 1
    else:
        print(f"FAIL {name}\n       signer.wasm {ours}\n       libwally    {theirs}")
        failed += 1


def wally_master(mnemonic, passphrase, testnet):
    seed = wally.bip39_mnemonic_to_seed512(mnemonic, passphrase or None)
    version = wally.BIP32_VER_TEST_PRIVATE if testnet else wally.BIP32_VER_MAIN_PRIVATE
    return wally.bip32_key_from_seed(seed, version, 0)


def wally_derive(key, path, public=False):
    flags = wally.BIP32_FLAG_KEY_PUBLIC if public else wally.BIP32_FLAG_KEY_PRIVATE
    return wally.bip32_key_from_parent_path(key, path, flags)


def wally_address(key, purpose, testnet):
    """The address libwally builds for one of BIP44, 49, 84 or 86's leaf keys."""
    pub = wally.bip32_key_get_pub_key(key)
    if purpose == 86:
        tweaked = wally.ec_public_key_bip341_tweak(pub, None, 0)
        return wally.addr_segwit_from_bytes(b"\x51\x20" + tweaked[1:], "tb" if testnet else "bc", 0)
    if purpose == 84:
        program = wally.witness_program_from_bytes(pub, wally.WALLY_SCRIPT_HASH160)
        return wally.addr_segwit_from_bytes(program, "tb" if testnet else "bc", 0)
    network = wally.WALLY_NETWORK_BITCOIN_TESTNET if testnet else wally.WALLY_NETWORK_BITCOIN_MAINNET
    if purpose == 49:
        program = wally.witness_program_from_bytes(pub, wally.WALLY_SCRIPT_HASH160)
        return wally.scriptpubkey_to_address(wally.scriptpubkey_p2sh_from_bytes(program, wally.WALLY_SCRIPT_HASH160), network)
    return wally.scriptpubkey_to_address(wally.scriptpubkey_p2pkh_from_bytes(pub, wally.WALLY_SCRIPT_HASH160), network)


def word_index():
    words = [wally.bip39_get_word(None, i) for i in range(2048)]
    return {w: i for i, w in enumerate(words)}


def check_seeds(signer_wasm, sha):
    """The seed itself: BIP39 in both directions, the fingerprint it derives to, and SeedQR."""
    index = word_index()
    for mnemonic, passphrase in SEEDS:
        tag = f"{len(mnemonic.split())} words" + (" with a passphrase" if passphrase else "")
        S = Signer(signer_wasm, sha).init()
        try:
            S.seed_from_mnemonic(bytearray(mnemonic.encode()), bytearray(passphrase.encode()))
            master = wally_master(mnemonic, passphrase, False)
            eq(f"fingerprint, {tag}", S.fingerprint, wally.bip32_key_get_fingerprint(master).hex())

            entropy = wally.bip39_mnemonic_to_bytes(None, mnemonic)
            eq(f"mnemonic from {len(entropy)} bytes of entropy",
               S.mnemonic_from_entropy(bytearray(entropy)).decode(),
               wally.bip39_mnemonic_from_bytes(None, entropy))

            if len(mnemonic.split()) in (12, 24):  # what SeedQR covers
                digits = "".join(f"{index[w]:04d}" for w in mnemonic.split())
                eq(f"SeedQR digits, {tag}", S.seedqr_from_mnemonic(bytearray(mnemonic.encode())).decode(), digits)
                eq(f"CompactSeedQR bytes, {tag}",
                   bytes(S.seedqr_from_mnemonic(bytearray(mnemonic.encode()), compact=True)), entropy)
        finally:
            S.unload()


def check_keys(signer_wasm, sha):
    """BIP32: the account xpubs, arbitrary paths, and BIP85 children."""
    mnemonic, passphrase = SEEDS[0]
    for testnet in (False, True):
        net = "testnet" if testnet else "mainnet"
        S = Signer(signer_wasm, sha).init(testnet=testnet)
        master = wally_master(mnemonic, passphrase, testnet)
        try:
            S.seed_from_mnemonic(bytearray(mnemonic.encode()))
            coin = 1 if testnet else 0
            for purpose in (44, 48, 49, 84, 86):
                for account in (0, 2):
                    path = [purpose + H, coin + H, account + H] + ([2 + H] if purpose == 48 else [])
                    eq(f"m/{purpose}h/{coin}h/{account}h xpub, {net}", S.xpub(purpose, account)["xpub"],
                       wally.bip32_key_to_base58(wally_derive(master, path), wally.BIP32_FLAG_KEY_PUBLIC))
            for path in ([H], [48 + H, coin + H, H, 2 + H, 7], [0, 1, 2, 3, 4, 5, 6, 7],
                         [2**32 - 1, 2**31 - 1, 0]):
                shown = "/".join(f"{v - H}h" if v >= H else str(v) for v in path)
                eq(f"m/{shown} xpub, {net}", S.path_xpub(path),
                   wally.bip32_key_to_base58(wally_derive(master, path), wally.BIP32_FLAG_KEY_PUBLIC))
            if not testnet:
                for words in (12, 18, 24):
                    for i in (0, 1, 3, 2**31 - 1):
                        entropy = wally.bip85_get_bip39_entropy(master, None, words, i)
                        eq(f"BIP85 {words} words at index {i}", S.bip85_mnemonic(words, i).decode(),
                           wally.bip39_mnemonic_from_bytes(None, entropy))
        finally:
            S.unload()


def check_addresses(signer_wasm, sha):
    mnemonic, passphrase = SEEDS[0]
    for testnet in (False, True):
        net = "testnet" if testnet else "mainnet"
        S = Signer(signer_wasm, sha).init(testnet=testnet)
        master = wally_master(mnemonic, passphrase, testnet)
        try:
            S.seed_from_mnemonic(bytearray(mnemonic.encode()))
            coin = 1 if testnet else 0
            for purpose in (44, 49, 84, 86):
                for account, chain, i in ((0, 0, 0), (0, 1, 1), (2, 1, 7), (0, 0, 99999)):
                    leaf = wally_derive(master, [purpose + H, coin + H, account + H, chain, i])
                    eq(f"m/{purpose}h/{coin}h/{account}h/{chain}/{i} address, {net}",
                       S.address(purpose, account, chain, i), wally_address(leaf, purpose, testnet))
        finally:
            S.unload()


def check_messages(signer_wasm, sha):
    """BIP137: the address shown for review, and the 65 bytes signed under it."""
    mnemonic, passphrase = SEEDS[0]
    S = Signer(signer_wasm, sha).init()
    master = wally_master(mnemonic, passphrase, False)
    try:
        S.seed_from_mnemonic(bytearray(mnemonic.encode()))
        for message in (b"dump\n", b"", b"a" * 240, bytes(range(32))):
            for purpose in (44, 49, 84):
                chain, i = 1, 2
                leaf = wally_derive(master, [purpose + H, H, H, chain, i])
                shown = S.message_review(message, purpose, 0, chain, i)
                tag = f"purpose {purpose}, {len(message)}-byte message"
                eq(f"message address, {tag}", shown["address"], wally_address(leaf, purpose, False))

                try:
                    digest = wally.format_bitcoin_message(message, wally.BITCOIN_MESSAGE_FLAG_HASH)
                except ValueError:
                    skip(f"message signature, {tag}", "libwally refuses this message")
                    continue
                priv = wally.bip32_key_get_priv_key(leaf)
                # Plain RFC6979, no low-R grinding: what Core's signmessage does, and what core.c does
                theirs = wally.ec_sig_from_bytes(
                    priv, digest, wally.EC_FLAG_ECDSA | wally.EC_FLAG_RECOVERABLE)
                recid = theirs[0] - WALLY_HEADER_BASE
                if not 0 <= recid <= 3:
                    sys.exit(f"libwally's recoverable header is {theirs[0]}, not {WALLY_HEADER_BASE} + a recovery id")
                eq(f"message signature, {tag}", S.message_sign(),
                   bytes([MSG_HEADER[purpose] + recid]) + theirs[1:])
    finally:
        S.unload()


def check_multisig(signer_wasm, sha):
    """P2WSH 2-of-3 with sorted keys: the receive address shown at registration, and the chain's addresses."""
    mnemonic, passphrase = SEEDS[0]
    S = Signer(signer_wasm, sha).init()
    accounts = [wally.bip32_key_from_base58(k.split("]")[1].split("/")[0]) for k in MULTISIG_KEYS]
    try:
        S.seed_from_mnemonic(bytearray(mnemonic.encode()))
        wallet = S.multisig_load("wsh(sortedmulti(2," + ",".join(MULTISIG_KEYS) + "))")
        for chain, i in ((0, 0), (0, 1), (1, 0), (1, 42)):
            keys = b"".join(wally.bip32_key_get_pub_key(wally_derive(a, [chain, i], public=True)) for a in accounts)
            script = wally.scriptpubkey_multisig_from_bytes(keys, 2, wally.WALLY_SCRIPT_MULTISIG_SORTED)
            program = wally.witness_program_from_bytes(script, wally.WALLY_SCRIPT_SHA256)
            theirs = wally.addr_segwit_from_bytes(program, "bc", 0)
            ours = wallet["receive"] if (chain, i) == (0, 0) else S.multisig_address(chain, i)
            eq(f"2-of-3 P2WSH address at {chain}/{i}", ours, theirs)
    finally:
        S.multisig_unload()
        S.unload()


def main():
    signer_wasm = Path(sys.argv[1]).read_bytes()
    sha = hashlib.sha256(signer_wasm).hexdigest()
    for check in (check_seeds, check_keys, check_addresses, check_messages, check_multisig):
        check(signer_wasm, sha)
    print(f"\n{passed} agreed with libwally, {failed} disagreed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
