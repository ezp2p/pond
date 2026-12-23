#include "key.h"

#include "encoding.h"
#include "json.h"
#include "seal.h"

#include <puddle_proto.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace pond {

static bool public_of(const unsigned char seed[32], PondKey &out, std::string &err)
{
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, 32);
    size_t len = 32;
    bool ok = k && EVP_PKEY_get_raw_public_key(k, out.pub, &len) == 1 && len == 32;
    EVP_PKEY_free(k);
    if (!ok) {
        err = "cannot make the Pond's key";
        return false;
    }
    unsigned char h[32];
    sha256(out.pub, 32, h);
    out.id = base32(h, 32);
    return true;
}

bool create_key(const std::string &data_dir, PondKey &out, std::string &err)
{
    std::string path = data_dir + "/pond.key";
    std::error_code ec;
    std::filesystem::create_directories(data_dir, ec);
    if (ec) {
        err = "cannot make " + data_dir;
        return false;
    }
    if (std::filesystem::exists(data_dir + "/pond.keys", ec)) { /* its key is missing: another wouldn't be this Pond's */
        err = data_dir + "/pond.keys is there without pond.key: put pond.key back, or move pond.keys away to make a different Pond";
        return false;
    }
    unsigned char seed[32];
    if (!random_bytes(seed, sizeof seed) || !public_of(seed, out, err)) {
        err = err.empty() ? "no randomness" : err;
        return false;
    }
    std::string line = hex(seed, 32) + "\n";
    unsigned char seal_sk[32];
    bool sealed = pond_seal_key(seed, seal_sk, out.seal_pub);
    OPENSSL_cleanse(seal_sk, sizeof seal_sk);
    OPENSSL_cleanse(seed, sizeof seed);
    if (!sealed) {
        err = "cannot make the Pond's sealing key";
        return false;
    }
    FILE *f = fopen(path.c_str(), "wx"); /* never over a key that is there: a Pond with a new key is a different Pond */
    if (!f) {
        OPENSSL_cleanse(line.data(), line.size());
        err = std::filesystem::exists(path) ? path + " already exists; this Pond already has a key" : "cannot write " + path;
        return false;
    }
    chmod(path.c_str(), 0600);
    bool ok = fwrite(line.data(), 1, line.size(), f) == line.size() && fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = fclose(f) == 0 && ok;
    OPENSSL_cleanse(line.data(), line.size());
    if (!ok) {
        std::filesystem::remove(path, ec);
        err = "cannot write " + path;
    }
    return ok;
}

/* ---- the key at rest (key.h) ---- */

namespace {

constexpr size_t SALT = 16, WRAPPED = 12 + 32 + 16, SECRET_MIN = 16;

bool read_all(const std::string &path, std::string &out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return false;
    std::ostringstream s;
    s << f.rdbuf();
    out = s.str();
    return true;
}

/* the 32-byte key a way in gives */
bool secret_key(const std::string &secret, const unsigned char salt[SALT], unsigned char kw[32])
{
    if (secret.size() < SECRET_MIN)
        return false;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    size_t len = 32;
    static const char info[] = "puddle-unlock-secret-v1";
    bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_salt(c, salt, SALT) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_key(c, (const unsigned char *)secret.data(), (int)secret.size()) == 1 &&
              EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *)info, (int)strlen(info)) == 1 && EVP_PKEY_derive(c, kw, &len) == 1 &&
              len == 32;
    EVP_PKEY_CTX_free(c);
    return ok;
}

bool passphrase_key(const std::string &pass, const unsigned char salt[SALT], unsigned log2_n, unsigned r, unsigned p, unsigned char kw[32])
{
    if (pass.empty() || log2_n < 10 || log2_n > 22 || r < 1 || r > 32 || p < 1 || p > 16)
        return false;
    uint64_t maxmem = (uint64_t)129 * r * ((uint64_t)1 << log2_n) * p + ((uint64_t)64 << 20);
    return EVP_PBE_scrypt(pass.data(), pass.size(), salt, SALT, (uint64_t)1 << log2_n, r, p, maxmem, kw, 32) == 1;
}

std::string aad_of(const std::string &kind, const std::string &id)
{
    return "pond-key-wrap-v1\n" + kind + "\n" + id;
}

bool aead(bool seal, const unsigned char kw[32], const unsigned char nonce[12], const std::string &aad, const unsigned char *in, size_t len,
          unsigned char *out, unsigned char tag[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, fin = 0;
    bool ok = c && EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr, seal ? 1 : 0) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 && EVP_CipherInit_ex(c, nullptr, nullptr, kw, nonce, -1) == 1 &&
              EVP_CipherUpdate(c, nullptr, &n, (const unsigned char *)aad.data(), (int)aad.size()) == 1 &&
              EVP_CipherUpdate(c, out, &n, in, (int)len) == 1 && (seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1) &&
              EVP_CipherFinal_ex(c, out + n, &fin) == 1 && (!seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* the seed wrapped (60 bytes, hex) under `kw` */
bool open_wrap(const std::string &wrapped_hex, const unsigned char kw[32], const std::string &kind, const std::string &id, unsigned char seed[32])
{
    unsigned char wrapped[WRAPPED], tag[16];
    if (!unhex(wrapped_hex, wrapped, WRAPPED))
        return false;
    memcpy(tag, wrapped + 12 + 32, 16);
    return aead(false, kw, wrapped, aad_of(kind, id), wrapped + 12, 32, seed, tag);
}

/* the 32-byte key that `u` gives for the way in `w` (secret or passphrase) */
bool key_for(const Json::Value &w, const Unlock &u, const std::string &kind, const unsigned char salt[SALT], unsigned char kw[32])
{
    if (kind == "secret" && !u.secret.empty())
        return secret_key(u.secret, salt, kw);
    if (kind == "passphrase" && !u.passphrase.empty() && w["scrypt"].isObject())
        return passphrase_key(u.passphrase, salt, w["scrypt"].get("log2_n", 0).asUInt(), w["scrypt"].get("r", 0).asUInt(),
                              w["scrypt"].get("p", 0).asUInt(), kw);
    if (!u.kind.empty() && u.kind == kind && u.kw.size() == 32) {
        memcpy(kw, u.kw.data(), 32);
        return true;
    }
    return false;
}

/* the seed out of a wrapped pond.key, by any way `u` gives. `by`: the member whose Puddle's key did. `used`: the way that did. */
bool unwrap(const Json::Value &j, const Unlock &u, unsigned char seed[32], std::string &id, std::string &err, std::string *by, Unlock *used)
{
    if (!get_string(j, "id", id) || !j.isMember("wraps") || !j["wraps"].isArray()) {
        err = "pond.key is damaged";
        return false;
    }
    bool tried = false;
    for (const Json::Value &w : j["wraps"]) {
        std::string kind, salt_hex, wrapped_hex;
        unsigned char salt[SALT], kw[32];
        if (!w.isObject() || !get_string(w, "kind", kind) || !get_string(w, "salt", salt_hex) || !get_string(w, "wrapped", wrapped_hex) ||
            !unhex(salt_hex, salt, SALT))
            continue; /* a way this doesn't know */
        if (!key_for(w, u, kind, salt, kw))
            continue;
        tried = true;
        bool ok = open_wrap(wrapped_hex, kw, kind, id, seed);
        if (ok && used) {
            used->kind = kind;
            used->kw.assign((const char *)kw, 32);
        }
        OPENSSL_cleanse(kw, sizeof kw);
        if (ok)
            return true;
    }
    if (u.kind == "puddle" && u.kw.size() == 32 && j["puddles"].isObject()) {
        tried = true;
        for (const std::string &m : j["puddles"].getMemberNames())
            if (j["puddles"][m].isString() && open_wrap(j["puddles"][m].asString(), (const unsigned char *)u.kw.data(), "puddle", id, seed)) {
                if (by)
                    *by = m;
                return true;
            }
    }
    err = tried ? "pond.key could not be unlocked with what was given (a wrong passphrase or secret?)"
                : "pond.key is wrapped: give its secret (unlock_secret_file in pond.yaml, POND_UNLOCK_SECRET_FILE or POND_UNLOCK_SECRET), "
                  "or run pondd in a terminal to type its passphrase";
    return false;
}

/* the seed the key file at `path` holds, unlocked, and the Pond it says it is for ("" if it doesn't: a plain line) */
bool seed_from(const std::string &path, const Unlock &u, unsigned char seed[32], std::string &id, std::string &err, std::string *by = nullptr,
               Unlock *used = nullptr)
{
    std::string text;
    id.clear();
    if (!read_all(path, text) || text.empty()) {
        err = "no key at " + path + " (run pondctl init)";
        return false;
    }
    bool ok;
    if (text[0] == '{') {
        Json::Value j;
        ok = parse_object(text, j) && j.get("v", 0).asInt() == 1;
        if (!ok)
            err = path + " is damaged";
        else
            ok = unwrap(j, u, seed, id, err, by, used);
    } else {
        ok = text.size() >= 64 && unhex(std::string_view(text).substr(0, 64), seed, 32);
        if (!ok)
            err = path + " is damaged";
    }
    OPENSSL_cleanse(text.data(), text.size());
    return ok;
}

void sync_dir(const std::string &dir)
{
    int fd = open(dir.c_str(), O_RDONLY);
    if (fd >= 0) {
        fsync(fd);
        close(fd);
    }
}

/* pond.keys, checked; `text` "" if there is none */
bool read_chain(const std::string &data_dir, std::string &text, pp_pond_head &head, std::string &err)
{
    std::string path = data_dir + "/pond.keys";
    char why[200] = "";
    text.clear();
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) && !ec)
        return true;
    if (!read_all(path, text) || pp_pond_chain_verify(text.data(), text.size(), nullptr, &head, why, sizeof why) != 0) {
        err = path + " is damaged" + (*why ? std::string(": ") + why : "");
        return false;
    }
    return true;
}

/* The Pond's seed, unlocked, with its public half, id and chain in `k`. Finishes replacing a key that was stopped halfway. */
bool read_seed(const std::string &data_dir, const Unlock &u, unsigned char seed[32], PondKey &k, std::string &err, Unlock *used = nullptr)
{
    const std::string path = data_dir + "/pond.key", next = path + ".next";
    pp_pond_head head;
    std::string id, why;
    if (!read_chain(data_dir, k.chain, head, err))
        return false;
    /* does `at` hold the key that the chain ends in? */
    auto current = [&](const std::string &at, std::string &e) {
        k.opened_by.clear();
        if (!seed_from(at, u, seed, id, e, &k.opened_by, used))
            return false;
        if (!public_of(seed, k, e)) {
            OPENSSL_cleanse(seed, 32);
            return false;
        }
        bool ok = k.chain.empty() || !memcmp(k.pub, head.sign_pub, 32);
        if (ok && !k.chain.empty())
            k.id = head.id;
        if (ok && (id.empty() || id == k.id))
            return true;
        OPENSSL_cleanse(seed, 32);
        e = ok ? at + " is damaged" : at + " is not the key pond.keys says this Pond has (an old copy?)";
        return false;
    };
    if (current(path, err))
        return true;
    std::error_code ec;
    if (k.chain.empty() || !std::filesystem::exists(next, ec) || !current(next, why))
        return false;
    if (rename(next.c_str(), path.c_str()) != 0) {
        OPENSSL_cleanse(seed, 32);
        err = "cannot write " + path;
        return false;
    }
    sync_dir(data_dir);
    err.clear();
    return true;
}

/* `text` as <data_dir>/<name>, whole or not at all, owner-only */
bool write_key_file(const std::string &data_dir, const std::string &name, const std::string &text, std::string &err)
{
    std::string path = data_dir + "/" + name, tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    bool ok = fd >= 0 && write(fd, text.data(), text.size()) == (ssize_t)text.size() && fsync(fd) == 0;
    if (fd >= 0)
        ok = close(fd) == 0 && ok;
    ok = ok && rename(tmp.c_str(), path.c_str()) == 0;
    if (!ok) {
        unlink(tmp.c_str());
        err = "cannot write " + path;
        return false;
    }
    sync_dir(data_dir);
    return true;
}

/* pond.key as JSON; false if it is plain, missing or damaged */
bool key_json(const std::string &path, Json::Value &j)
{
    std::string text;
    return read_all(path, text) && !text.empty() && text[0] == '{' && parse_object(text, j);
}

std::string json_line(const Json::Value &j)
{
    Json::StreamWriterBuilder b;
    b["indentation"] = "";
    return Json::writeString(b, j) + "\n";
}

/* held while pond.key is changed: pondd and pondctl both do */
struct KeyLock {
    int fd;
    explicit KeyLock(const std::string &data_dir) : fd(open((data_dir + "/pond.key.lock").c_str(), O_RDONLY | O_CREAT | O_CLOEXEC, 0600))
    {
        if (fd >= 0)
            flock(fd, LOCK_EX);
    }
    ~KeyLock()
    {
        if (fd >= 0)
            close(fd);
    }
};

/* an unlock key for the Pond `id` whose key is `signer`: pond.key's "unlock" (key.h). null if it can't be made. */
Json::Value make_unlock(const pp_signer &signer)
{
    unsigned char seed[32], pub[32];
    char cert[PP_UNLOCK_SIG_LEN + 1];
    Json::Value v;
    if (random_bytes(seed, 32) && pp_ed25519_public(seed, pub) == 0 && pp_unlock_cert_sign(&signer, pub, cert) == 0) {
        v = Json::Value(Json::objectValue);
        v["seed"] = hex(seed, 32);
        v["pub"] = hex(signer.pub, 32);
        v["cert"] = cert;
    }
    OPENSSL_cleanse(seed, sizeof seed);
    return v;
}

/* pond.key's "unlock", checked: its certificate is by the key `j` says the Pond has. `key`: that key. */
bool unlock_of(const Json::Value &j, const std::string &id, unsigned char key[32], unsigned char seed[32], std::string &cert)
{
    std::string s, p;
    unsigned char pub[32];
    const Json::Value &u = j["unlock"];
    return u.isObject() && get_string(u, "seed", s) && get_string(u, "pub", p) && get_string(u, "cert", cert) && unhex(s, seed, 32) &&
           unhex(p, key, 32) && pp_ed25519_public(seed, pub) == 0 && pp_unlock_cert_verify(id.c_str(), key, pub, cert.c_str()) == 1;
}

/* what a terminal types, not shown */
std::string ask_hidden(const char *prompt)
{
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0)
        return "";
    struct termios was, quiet;
    bool tty = tcgetattr(fd, &was) == 0;
    if (tty) {
        quiet = was;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(fd, TCSAFLUSH, &quiet);
    }
    if (write(fd, prompt, strlen(prompt)) < 0) {}
    std::string out;
    char ch;
    while (read(fd, &ch, 1) == 1 && ch != '\n')
        out += ch;
    if (tty)
        tcsetattr(fd, TCSAFLUSH, &was);
    if (write(fd, "\n", 1) < 0) {}
    close(fd);
    if (!out.empty() && out.back() == '\r')
        out.pop_back();
    return out;
}

} // namespace

bool unlock_from_env(const std::string &secret_file, bool ask, Unlock &out, std::string &err)
{
    std::string file = secret_file;
    if (file.empty() && getenv("POND_UNLOCK_SECRET_FILE"))
        file = getenv("POND_UNLOCK_SECRET_FILE");
    if (!file.empty()) {
        if (!read_all(file, out.secret)) {
            err = "cannot read the unlock secret file " + file;
            return false;
        }
        while (!out.secret.empty() && (out.secret.back() == '\n' || out.secret.back() == '\r'))
            out.secret.pop_back();
    } else if (getenv("POND_UNLOCK_SECRET")) {
        out.secret = getenv("POND_UNLOCK_SECRET");
    }
    if (ask && out.secret.empty())
        out.passphrase = ask_hidden("pond.key passphrase: ");
    return true;
}

bool key_wrapped(const std::string &data_dir, std::string *id)
{
    std::string text;
    if (id)
        id->clear();
    if (!read_all(data_dir + "/pond.key", text) || text.empty() || text[0] != '{')
        return false;
    Json::Value j;
    if (id && parse_object(text, j))
        get_string(j, "id", *id);
    return true;
}

bool load_key(const std::string &data_dir, PondKey &out, std::string &err, const Unlock &unlock)
{
    unsigned char seed[32];
    if (!read_seed(data_dir, unlock, seed, out, err))
        return false;
    bool ok = true;
    {
        out.secret.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, 32), EVP_PKEY_free);
        out.seal_secret.reset(new unsigned char[32], [](unsigned char *p) {
            OPENSSL_cleanse(p, 32);
            delete[] p;
        });
        if (!out.secret || !pond_seal_key(seed, out.seal_secret.get(), out.seal_pub)) {
            err = "cannot load the Pond's key";
            ok = false;
        }
    }
    OPENSSL_cleanse(seed, sizeof seed);
    return ok;
}

/* a key file's text: `seed` wrapped for `ways`, or a plain line when they give none; "" (and `err`) if it can't be made */
static std::string key_text(const unsigned char seed[32], const std::string &id, const Unlock &ways, unsigned log2_n, const Json::Value &puddles,
                            std::string &err)
{
    if (ways.secret.empty() && ways.passphrase.empty())
        return hex(seed, 32) + "\n";
    if (!ways.secret.empty() && ways.secret.size() < SECRET_MIN) {
        err = "an unlock secret needs at least 16 bytes";
        return "";
    }
    Json::Value j(Json::objectValue), wraps(Json::arrayValue);
    j["v"] = 1;
    j["id"] = id;
    for (int which = 0; which < 2; which++) {
        const std::string &given = which == 0 ? ways.secret : ways.passphrase;
        if (given.empty())
            continue;
        unsigned char salt[SALT], kw[32], wrapped[WRAPPED];
        bool ok = random_bytes(salt, SALT) && random_bytes(wrapped, 12) &&
                  (which == 0 ? secret_key(given, salt, kw) : passphrase_key(given, salt, log2_n, 8, 1, kw)) &&
                  aead(true, kw, wrapped, aad_of(which == 0 ? "secret" : "passphrase", id), seed, 32, wrapped + 12, wrapped + 12 + 32);
        OPENSSL_cleanse(kw, sizeof kw);
        if (!ok) {
            err = "cannot wrap the key";
            return "";
        }
        Json::Value w(Json::objectValue);
        w["kind"] = which == 0 ? "secret" : "passphrase";
        w["salt"] = hex(salt, SALT);
        if (which == 1) {
            w["scrypt"]["log2_n"] = log2_n;
            w["scrypt"]["r"] = 8;
            w["scrypt"]["p"] = 1;
        }
        w["wrapped"] = hex(wrapped, WRAPPED);
        wraps.append(w);
    }
    j["wraps"] = wraps;
    pp_signer signer;
    pp_signer_from_seed(&signer, id.c_str(), seed);
    j["unlock"] = make_unlock(signer);
    if (j["unlock"].isNull()) {
        err = "cannot make an unlock key";
        return "";
    }
    if (puddles.isObject() && !puddles.empty())
        j["puddles"] = puddles;
    return json_line(j);
}

bool rewrap_key(const std::string &data_dir, const Unlock &unlock, const Unlock &ways, std::string &err, unsigned log2_n)
{
    unsigned char seed[32];
    PondKey k;
    const KeyLock lock(data_dir);
    if (!read_seed(data_dir, unlock, seed, k, err))
        return false;
    Json::Value was;
    key_json(data_dir + "/pond.key", was);
    std::string text = key_text(seed, k.id, ways, log2_n, was.isObject() ? was["puddles"] : Json::Value(), err); /* the same seed: they still open it */
    OPENSSL_cleanse(seed, sizeof seed);
    bool ok = !text.empty() && write_key_file(data_dir, "pond.key", text, err);
    OPENSSL_cleanse(text.data(), text.size());
    return ok;
}

/* ---- a locked Pond (key.h) ---- */

LockedKey::~LockedKey()
{
    OPENSSL_cleanse(unlock_seed, sizeof unlock_seed);
}

bool read_locked(const std::string &data_dir, LockedKey &out, std::string &err)
{
    const std::string path = data_dir + "/pond.key", next = path + ".next";
    pp_pond_head head;
    const KeyLock lock(data_dir);
    if (!read_chain(data_dir, out.chain, head, err))
        return false;
    /* does `at` hold the key the Pond has? Its certificate says so, without opening it. */
    auto current = [&](const std::string &at) {
        Json::Value j;
        if (!key_json(at, j) || !get_string(j, "id", out.id) || !unlock_of(j, out.id, out.pub, out.unlock_seed, out.cert))
            return false;
        unsigned char h[32];
        sha256(out.pub, 32, h);
        return out.chain.empty() ? base32(h, 32) == out.id : out.id == head.id && !memcmp(out.pub, head.sign_pub, 32);
    };
    bool ok = current(path);
    if (!ok && !out.chain.empty() && current(next)) { /* replacing the key was stopped halfway: finished, as read_seed does */
        ok = rename(next.c_str(), path.c_str()) == 0;
        sync_dir(data_dir);
    }
    if (!ok) {
        err = "pond.key has no unlock key for this Pond yet: start pondd with its secret or passphrase once, and it makes one";
        return false;
    }
    out.kid = sha256_hex(std::string_view((const char *)out.pub, 32)).substr(0, PP_HISTORY_KID_LEN);
    return true;
}

bool ensure_unlock_key(const std::string &data_dir, const PondKey &key, std::string &err)
{
    const KeyLock lock(data_dir);
    Json::Value j;
    unsigned char pub[32], seed[32];
    std::string cert;
    if (!key_json(data_dir + "/pond.key", j))
        return true; /* plain: never locked */
    bool have = unlock_of(j, key.id, pub, seed, cert) && !memcmp(pub, key.pub, 32);
    OPENSSL_cleanse(seed, sizeof seed);
    if (have)
        return true;
    pp_signer signer = {};
    signer.id = key.id.c_str();
    memcpy(signer.pub, key.pub, 32);
    signer.user = (void *)&key;
    signer.sign = [](void *u, const void *data, size_t len, unsigned char sig[64]) {
        return ((const PondKey *)u)->sign(std::string_view((const char *)data, len), sig) ? 0 : -1;
    };
    j["unlock"] = make_unlock(signer);
    if (j["unlock"].isNull()) {
        err = "cannot make an unlock key";
        return false;
    }
    return write_key_file(data_dir, "pond.key", json_line(j), err);
}

bool wrapping_key(const std::string &data_dir, const Unlock &u, std::string &kind, std::string &kw, std::string &err)
{
    unsigned char seed[32];
    PondKey k;
    Unlock used;
    const KeyLock lock(data_dir);
    if (!read_seed(data_dir, u, seed, k, err, &used))
        return false;
    OPENSSL_cleanse(seed, sizeof seed);
    if (used.kw.size() != 32) {
        err = "pond.key isn't wrapped";
        return false;
    }
    kind = used.kind, kw = used.kw;
    return true;
}

std::map<std::string, bool> unlockers(const std::string &data_dir)
{
    std::map<std::string, bool> out;
    Json::Value j;
    if (key_json(data_dir + "/pond.key", j) && j["puddles"].isObject())
        for (const std::string &m : j["puddles"].getMemberNames())
            out[m] = j["puddles"][m].isString() && !j["puddles"][m].asString().empty();
    return out;
}

bool allow_unlock(const std::string &data_dir, const std::string &member, bool allow, std::string &err)
{
    const KeyLock lock(data_dir);
    Json::Value j;
    if (!key_json(data_dir + "/pond.key", j)) {
        err = "pond.key is plain, so this Pond is never locked: wrap it first (pondctl key wrap)";
        return false;
    }
    if (!j["puddles"].isObject())
        j["puddles"] = Json::Value(Json::objectValue);
    Json::Value &p = j["puddles"];
    if (allow == p.isMember(member))
        return true;
    if (allow && p.size() >= UNLOCKERS_MAX) {
        err = "too many are allowed already";
        return false;
    }
    if (allow)
        p[member] = "";
    else
        p.removeMember(member);
    return write_key_file(data_dir, "pond.key", json_line(j), err);
}

bool set_unlocker(const std::string &data_dir, const PondKey &key, const std::string &member, const unsigned char kw[32], std::string &err)
{
    const KeyLock lock(data_dir);
    Json::Value j;
    unsigned char seed[32], wrapped[WRAPPED], pub[32], useed[32];
    std::string id, cert;
    size_t n = 32;
    /* pond.key must still be the key this process has: pondctl may have replaced it */
    if (!key_json(data_dir + "/pond.key", j) || !get_string(j, "id", id) || id != key.id || !j["puddles"].isObject() ||
        !j["puddles"].isMember(member) || !unlock_of(j, id, pub, useed, cert) || memcmp(pub, key.pub, 32) != 0) {
        err = "not allowed";
        return false;
    }
    OPENSSL_cleanse(useed, sizeof useed);
    bool ok = key.secret && EVP_PKEY_get_raw_private_key(key.secret.get(), seed, &n) == 1 && n == 32 && random_bytes(wrapped, 12) &&
              aead(true, kw, wrapped, aad_of("puddle", id), seed, 32, wrapped + 12, wrapped + 12 + 32);
    OPENSSL_cleanse(seed, sizeof seed);
    if (!ok) {
        err = "cannot wrap the key";
        return false;
    }
    j["puddles"][member] = hex(wrapped, WRAPPED);
    return write_key_file(data_dir, "pond.key", json_line(j), err);
}

/* ---- replacing the key (key.h) ---- */

bool make_backup_key(std::string &text)
{
    unsigned char seed[32];
    bool ok = random_bytes(seed, sizeof seed);
    if (ok)
        text = base32(seed, sizeof seed);
    OPENSSL_cleanse(seed, sizeof seed);
    return ok;
}

/* a backup key as typed: capitals, spaces and dashes don't matter */
static bool backup_seed(const std::string &typed, unsigned char seed[32])
{
    std::string t;
    for (char c : typed)
        if (c != ' ' && c != '-' && c != '\t' && c != '\r' && c != '\n')
            t += c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
    bool ok = t.size() == 52 && pp_base32_decode(t.c_str(), seed, 32) == 0;
    OPENSSL_cleanse(t.data(), t.size());
    return ok;
}

static bool backup_public(const std::string &typed, unsigned char pub[32])
{
    unsigned char seed[32];
    bool ok = backup_seed(typed, seed) && pp_ed25519_public(seed, pub) == 0;
    OPENSSL_cleanse(seed, sizeof seed);
    return ok;
}

bool start_chain(const std::string &data_dir, const Unlock &unlock, const std::string &backup, std::string &err)
{
    unsigned char seed[32], pub[32];
    PondKey k;
    if (!read_seed(data_dir, unlock, seed, k, err))
        return false;
    bool ok = false;
    char line[PP_POND_RECORD_MAX];
    size_t n = 0;
    if (!k.chain.empty())
        err = "this Pond has a backup key already; replacing the Pond's key gives a new one";
    else if (!backup_public(backup, pub))
        err = "that is not a backup key";
    else if (!(n = pp_pond_chain_start(seed, pub, line, sizeof line)))
        err = "cannot sign with the Pond's key";
    else
        ok = write_key_file(data_dir, "pond.keys", std::string(line, n), err);
    OPENSSL_cleanse(seed, sizeof seed);
    return ok;
}

bool replace_key(const std::string &data_dir, const Unlock &unlock, const std::string &backup, const std::string &next_backup, std::string &err,
                 unsigned log2_n)
{
    unsigned char seed[32], fresh[32], bseed[32] = {}, next_pub[32];
    PondKey k;
    const KeyLock lock(data_dir);
    if (!read_seed(data_dir, unlock, seed, k, err))
        return false;
    bool ok = false;
    char line[PP_POND_RECORD_MAX];
    size_t n = 0;
    std::string text;
    if (k.chain.empty())
        err = "this Pond has no backup key: make one first (pondctl key backup)";
    else if (!backup_seed(backup, bseed) || !backup_public(next_backup, next_pub))
        err = "that is not a backup key";
    else if (!random_bytes(fresh, sizeof fresh))
        err = "no randomness";
    else if (!(n = pp_pond_chain_next(k.chain.data(), k.chain.size(), seed, fresh, bseed, next_pub, line, sizeof line)))
        err = "that is not this Pond's backup key";
    else {
        /* a wrapped key stays wrapped, for whatever was given to open it */
        Unlock ways = key_wrapped(data_dir) ? unlock : Unlock{};
        /* who may unlock it stays; their Puddles give a key for the new seed again */
        Json::Value was, puddles(Json::objectValue);
        if (key_json(data_dir + "/pond.key", was) && was["puddles"].isObject())
            for (const std::string &m : was["puddles"].getMemberNames())
                puddles[m] = "";
        text = key_text(fresh, k.id, ways, log2_n, puddles, err);
        std::string chain = k.chain + std::string(line, n), id;
        char why[200] = "";
        pp_pond_head head;
        unsigned char again[32];
        if (text.empty()) {
            /* err says */
        } else if (pp_pond_chain_verify(chain.data(), chain.size(), k.id.c_str(), &head, why, sizeof why) != 0) {
            err = why;
        } else if (write_key_file(data_dir, "pond.key.next", text, err) && seed_from(data_dir + "/pond.key.next", unlock, again, id, err)) {
            /* it opens again: the chain may name it. From then on it is the key, even if this stops here (read_seed). */
            OPENSSL_cleanse(again, sizeof again);
            ok = write_key_file(data_dir, "pond.keys", chain, err);
            if (ok && rename((data_dir + "/pond.key.next").c_str(), (data_dir + "/pond.key").c_str()) == 0)
                sync_dir(data_dir);
        }
    }
    OPENSSL_cleanse(text.data(), text.size());
    OPENSSL_cleanse(seed, sizeof seed);
    OPENSSL_cleanse(fresh, sizeof fresh);
    OPENSSL_cleanse(bseed, sizeof bseed);
    return ok;
}

bool PondKey::sign(std::string_view data, unsigned char sig[64]) const
{
    if (!secret)
        return false;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t len = 64;
    bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, secret.get()) == 1 &&
              EVP_DigestSign(ctx, sig, &len, (const unsigned char *)data.data(), data.size()) == 1 && len == 64;
    EVP_MD_CTX_free(ctx);
    return ok;
}

} // namespace pond
