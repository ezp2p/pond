#pragma once

/* The Pond's key (docs/design.md, "Who a Pond is"): an Ed25519 key pair in <data_dir>/pond.key, mode 0600. Its id is base32 of
 * the SHA-256 of its first public key, and is what members sign their requests for. The key can be replaced (ezp2p/pond#58); the id
 * stays. <data_dir>/pond.keys, which is public, is the chain that says how the key came to be what it is. */

#include <map>
#include <memory>
#include <string>
#include <string_view>

typedef struct evp_pkey_st EVP_PKEY;

namespace pond {

struct PondKey {
    unsigned char pub[32];
    std::string id; /* 52 characters */
    std::shared_ptr<EVP_PKEY> secret; /* the private key, held for signing receipts (load_key fills it; create_key does not) */
    /* The sealing key (X25519), derived from the same seed (spec/09): members seal their requests to `seal_pub`. load_key fills
     * both halves; create_key only the public one. */
    unsigned char seal_pub[32] = {};
    std::shared_ptr<unsigned char> seal_secret;

    std::string opened_by; /* the member whose Puddle's key opened a wrapped pond.key (ezp2p/pond#60); "" if it was something else */

    std::string chain; /* pond.keys (the wiki's protocol/ponds, "Keys"); "" until there is a backup key */

    /* Ed25519 over `data`. false if this key has no private half, or signing failed. */
    bool sign(std::string_view data, unsigned char sig[64]) const;
};

/* Make a key in `data_dir` (which is made too). Refuses if one is already there: a Pond with a new key is a different Pond. */
bool create_key(const std::string &data_dir, PondKey &out, std::string &err);

/* How pond.key may be kept (ezp2p/pond#53; the wiki's pond/design, "The key at rest"): as a hex line (the default), or
 * wrapped, so a copy of the data folder alone is not the Pond:
 *
 *   {"v":1,"id":"<the Pond's id>","wraps":[{"kind":"secret","salt":"<16 bytes>","wrapped":"<60 bytes>"},
 *                                          {"kind":"passphrase","salt":..,"scrypt":{"log2_n":17,"r":8,"p":1},"wrapped":..}]}
 *
 * Each way in gives a 32-byte key, as a Puddle's keyring does (the wiki's protocol/storage): a container secret (at least
 * 16 bytes) HKDF-SHA256(secret, salt, "puddle-unlock-secret-v1"); a passphrase scrypt(passphrase, salt). The key's seed is
 * wrapped under it: a random 12-byte nonce, then ChaCha20-Poly1305 with aad "pond-key-wrap-v1
<kind>
<id>". Unwrapping
 * checks the seed gives that id. */
struct Unlock {
    std::string secret;     /* a container secret ("" for none) */
    std::string passphrase; /* "" for none */
    std::string kind, kw;   /* or the 32-byte key a way in of that kind ("secret", "passphrase", "puddle") gives */
};

/* What there is to unlock pond.key with: from `secret_file` (the `unlock_secret_file` setting) or $POND_UNLOCK_SECRET_FILE,
 * or $POND_UNLOCK_SECRET; and, when the key is wrapped for a passphrase, none of those opens it and `ask` (a terminal is
 * there), a passphrase asked for. false (and `err`) if a secret file is named but can't be read. */
bool unlock_from_env(const std::string &secret_file, bool ask, Unlock &out, std::string &err);

/* Whether pond.key in `data_dir` is wrapped; the Pond's id without unlocking it ("" if there is none). */
bool key_wrapped(const std::string &data_dir, std::string *id = nullptr);

/* Read pond.key, unwrapping it with `unlock` when it is wrapped. */
bool load_key(const std::string &data_dir, PondKey &out, std::string &err, const Unlock &unlock = {});

/* Keep pond.key wrapped for the ways in `ways` gives (a secret, a passphrase, or both; replacing the ways it had), or
 * (`ways` empty) as a plain hex line again. The key itself (and so the Pond) stays the same: `unlock` opens it as it is now.
 * Written whole or not at all. */
bool rewrap_key(const std::string &data_dir, const Unlock &unlock, const Unlock &ways, std::string &err, unsigned log2_n = 17);

/* A locked Pond (ezp2p/pond#60; the wiki's protocol/unlock): pondd started with nothing that opens a wrapped pond.key waits for
 * someone who can. A wrapped pond.key also says:
 *
 *   "unlock":{"seed":..,"pub":..,"cert":..}   an Ed25519 key in the clear, to sign with while locked; the Pond's public key, and
 *                                             its certificate for the unlock key (pp_unlock_cert_sign)
 *   "puddles":{"<member>":"<60 bytes>"}       the operators whose Puddles may unlock it: the seed wrapped under a key only that
 *                                             Puddle keeps (kind "puddle"), or "" until the Puddle has given one */
struct LockedKey {
    std::string id, kid; /* `kid`: which key is locked, the first 32 hex characters of its SHA-256 */
    unsigned char pub[32], unlock_seed[32];
    std::string cert, chain;
    ~LockedKey();
};
bool read_locked(const std::string &data_dir, LockedKey &out, std::string &err);
/* Give a wrapped pond.key an unlock key if it has none yet (`key` is it, opened). Nothing to do for a plain one. */
bool ensure_unlock_key(const std::string &data_dir, const PondKey &key, std::string &err);
/* The 32-byte key that `u`'s secret or passphrase gives, checked to open pond.key, and which kind it is. */
bool wrapping_key(const std::string &data_dir, const Unlock &u, std::string &kind, std::string &kw, std::string &err);

/* Whose Puddles may unlock it, and whether each has given its key: member -> given. */
std::map<std::string, bool> unlockers(const std::string &data_dir);
constexpr size_t UNLOCKERS_MAX = 20;
bool allow_unlock(const std::string &data_dir, const std::string &member, bool allow, std::string &err);
/* The key a member's Puddle made and keeps: it opens pond.key from now on. Only for a member allowed. */
bool set_unlocker(const std::string &data_dir, const PondKey &key, const std::string &member, const unsigned char kw[32], std::string &err);

/* Replacing the key (ezp2p/pond#58). It needs the Pond's key and the backup key, which only the operator keeps, so a stolen
 * pond.key can't replace itself. A backup key is 52 characters of base32, the seed of an Ed25519 key. */
bool make_backup_key(std::string &text);

/* Begin pond.keys, committing to `backup`. Refuses if it has begun: only replacing the key changes the backup key. */
bool start_chain(const std::string &data_dir, const Unlock &unlock, const std::string &backup, std::string &err);

/* A new key for this Pond, approved by `backup`, and `next_backup` from now on. A wrapped pond.key stays wrapped, for what
 * `unlock` gives. The new key is written beside the old, then the chain, then it takes the old one's place: stopped anywhere,
 * load_key finishes it or the old key still stands. */
bool replace_key(const std::string &data_dir, const Unlock &unlock, const std::string &backup, const std::string &next_backup, std::string &err,
                 unsigned log2_n = 17);

} // namespace pond
