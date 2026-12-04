/* The parts of the Pond that must agree with Puddle byte for byte: base32 and base64, key chains (with rolls, and every way a
 * forged or damaged one fails), and request signatures. The chains here are made from Puddle's documented formats
 * (harness.h); e2e_test checks them against a real Puddle. */

#include "harness.h"

#include <sys/stat.h>

#include "identity.h"
#include "key.h"
#include "reqsig.h"
#include "seal.h"
#include "text.h"

using namespace pond;

static bool chain_ok(const std::string &text, ChainHead *head = nullptr)
{
    ChainHead h;
    std::string why;
    bool ok = verify_chain(text, h, why);
    if (head)
        *head = h;
    return ok;
}

/* `chain` with its `n`th line (0-based) changed by `edit`. */
static std::string with_line(const std::string &chain, size_t n, const std::function<void(std::string &)> &edit)
{
    std::vector<std::string> lines;
    size_t p = 0;
    while (p < chain.size()) {
        size_t nl = chain.find('\n', p);
        lines.push_back(chain.substr(p, nl - p));
        p = nl + 1;
    }
    edit(lines[n]);
    std::string out;
    for (auto &l : lines)
        out += l + "\n";
    return out;
}

static void replace(std::string &s, const std::string &from, const std::string &to)
{
    size_t at = s.find(from);
    if (at != std::string::npos)
        s.replace(at, from.size(), to);
}

/* Sealing (spec/09) is HPKE, and RFC 9180's own vectors for the suite (A.2.1) are what keep this and Puddle's agreeing. */
static std::string bytes_of(const char *hexs)
{
    std::string out(strlen(hexs) / 2, '\0');
    unhex(hexs, (unsigned char *)out.data(), out.size());
    return out;
}

static void sealing()
{
    std::string ikm_e = bytes_of("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"),
                ikm_r = bytes_of("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df"),
                info = bytes_of("4f6465206f6e2061204772656369616e2055726e"),
                pt = bytes_of("4265617574792069732074727574682c20747275746820626561757479");
    unsigned char sk_e[32], pk_e[32], sk_r[32], pk_r[32], enc[32];
    CHECK(x25519_derive(ikm_e.data(), 32, sk_e, pk_e) && hex(pk_e, 32) == "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    CHECK(x25519_derive(ikm_r.data(), 32, sk_r, pk_r) && hex(sk_r, 32) == "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    Hpke s, r;
    CHECK(hpke_sender_with(sk_e, pk_r, info, enc, s) && hpke_receiver(enc, sk_r, info, r));
    CHECK(hex(s.key, 32) == "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91" && hex(s.base_nonce, 12) == "5c4d98150661b848853b547f");
    std::string ct, back;
    s.seq = r.seq = 1;
    CHECK(hpke_seal(s, bytes_of("436f756e742d31"), pt, ct) &&
          hex((const unsigned char *)ct.data(), ct.size()) ==
              "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c");
    CHECK(hpke_open(r, bytes_of("436f756e742d31"), ct, back) && back == pt);
    unsigned char out[32];
    CHECK(hpke_export(s, bytes_of("54657374436f6e74657874"), out, 32) &&
          hex(out, 32) == "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53");
    /* answers: records bound to their status and place, and the last one marked */
    unsigned char key[32];
    CHECK(answer_key(s, key));
    std::string big(3 * SEAL_RECORD + 5, 'x'), sealed, opened;
    CHECK(seal_answer(key, 200, big, sealed) && sealed.size() == big.size() + 4 * SEAL_TAG);
    CHECK(open_answer(key, 200, sealed, opened) && opened == big);
    CHECK(!open_answer(key, 404, sealed, opened));
    CHECK(!open_answer(key, 200, sealed.substr(0, SEAL_RECORD + SEAL_TAG), opened)); /* cut short after a whole record */
    CHECK(seal_answer(key, 202, "", sealed) && sealed.size() == SEAL_TAG && open_answer(key, 202, sealed, opened) && opened.empty());
}

/* Replacing the key (ezp2p/pond#58): the id stays; it needs the right backup key; wrapped stays wrapped; stopped halfway is fine. */
static void key_replaced()
{
    char tmpl[] = "/tmp/pond-keys-XXXXXX";
    std::string dir = mkdtemp(tmpl), err, b1, b2, b3;
    auto slurp = [&](const char *name) {
        std::ifstream f(dir + "/" + name);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    auto put = [&](const char *name, const std::string &text) { std::ofstream(dir + "/" + name) << text; };
    PondKey made, k, was;
    Unlock none, secret;
    secret.secret = "a container secret, long enough";
    CHECK(create_key(dir, made, err) && make_backup_key(b1) && make_backup_key(b2) && make_backup_key(b3) && b1.size() == 52 && b1 != b2);
    CHECK(!replace_key(dir, none, b1, b2, err) && err.find("no backup key") != std::string::npos);
    CHECK(!start_chain(dir, none, "nonsense", err));
    CHECK(start_chain(dir, none, b1, err) && !start_chain(dir, none, b2, err));
    CHECK(load_key(dir, was, err) && was.id == made.id && !was.chain.empty());
    const std::string old_key = slurp("pond.key"), old_chain = slurp("pond.keys");
    CHECK(!replace_key(dir, none, b2, b3, err) && slurp("pond.key") == old_key && slurp("pond.keys") == old_chain);
    /* typed with capitals and spaces */
    std::string typed;
    for (size_t i = 0; i < b1.size(); i++)
        typed += std::string(i && i % 4 == 0 ? " " : "") + (char)toupper((unsigned char)b1[i]);
    CHECK(replace_key(dir, none, typed, b2, err));
    CHECK(load_key(dir, k, err) && k.id == made.id && memcmp(k.pub, was.pub, 32) != 0 && memcmp(k.seal_pub, was.seal_pub, 32) != 0);
    CHECK(k.chain.rfind(was.chain, 0) == 0 && k.chain.size() > was.chain.size());
    CHECK(!replace_key(dir, none, b1, b3, err)); /* a used backup key is no good again */
    /* wrapped: stays wrapped, and the same Pond */
    CHECK(rewrap_key(dir, none, secret, err, 10) && replace_key(dir, secret, b2, b3, err, 10) && key_wrapped(dir));
    std::string id;
    CHECK(key_wrapped(dir, &id) && id == made.id && !load_key(dir, k, err) && load_key(dir, k, err, secret) && k.id == made.id);
    /* stopped after the chain was written: the key waiting beside takes its place; before it: the old key stands */
    const std::string new_key = slurp("pond.key"), new_chain = slurp("pond.keys");
    put("pond.key", old_key), put("pond.key.next", new_key);
    CHECK(load_key(dir, was, err, secret) && !memcmp(was.pub, k.pub, 32) && slurp("pond.key") == new_key && !std::ifstream(dir + "/pond.key.next"));
    put("pond.key", old_key), put("pond.keys", old_chain), put("pond.key.next", new_key);
    CHECK(load_key(dir, was, err, secret) && was.id == made.id && !memcmp(was.pub, made.pub, 32));
    /* an old pond.key put back from a backup is said to be that, and a damaged chain is refused */
    put("pond.keys", new_chain);
    unlink((dir + "/pond.key.next").c_str());
    CHECK(!load_key(dir, was, err) && err.find("old copy") != std::string::npos);
    put("pond.key", new_key), put("pond.keys", new_chain.substr(0, new_chain.size() - 5));
    CHECK(!load_key(dir, was, err, secret) && err.find("damaged") != std::string::npos);
    /* pond.keys without pond.key: init doesn't quietly make a different Pond */
    unlink((dir + "/pond.key").c_str());
    CHECK(!create_key(dir, was, err));
    std::filesystem::remove_all(dir);
}

/* pond.key kept wrapped (key.h): opened by its secret or passphrase, not without; the Pond the same Pond throughout; and back
 * to a plain line. */
static void key_at_rest()
{
    char tmpl[] = "/tmp/pond-key-XXXXXX";
    std::string dir = mkdtemp(tmpl);
    std::string err;
    PondKey made, k;
    CHECK(create_key(dir, made, err));
    CHECK(!key_wrapped(dir));
    std::string plain;
    std::getline(std::ifstream(dir + "/pond.key") >> std::ws, plain);
    CHECK(plain.size() == 64);
    Unlock none, secret, pass, both, wrong;
    secret.secret = "a container secret, long enough";
    pass.passphrase = "correct horse";
    both.secret = secret.secret;
    both.passphrase = pass.passphrase;
    wrong.secret = "another secret, long enough too";
    Unlock short_secret;
    short_secret.secret = "too short";
    CHECK(!rewrap_key(dir, none, short_secret, err) && err.find("16 bytes") != std::string::npos);
    CHECK(rewrap_key(dir, none, both, err, 10)); /* scrypt's cost lowered for the test */
    std::string id;
    CHECK(key_wrapped(dir, &id) && id == made.id);
    std::ifstream f(dir + "/pond.key");
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    CHECK(text.find(plain.substr(0, 64)) == std::string::npos && text.find("\"kind\":\"secret\"") != std::string::npos);
    struct stat sb;
    CHECK(stat((dir + "/pond.key").c_str(), &sb) == 0 && (sb.st_mode & 077) == 0);
    CHECK(!load_key(dir, k, err) && err.find("wrapped") != std::string::npos);
    CHECK(!load_key(dir, k, err, wrong) && err.find("wrong") != std::string::npos);
    CHECK(load_key(dir, k, err, secret) && k.id == made.id && k.secret);
    PondKey k2;
    CHECK(load_key(dir, k2, err, pass) && k2.id == made.id && !memcmp(k2.seal_pub, k.seal_pub, 32));
    unsigned char sig[64];
    CHECK(k2.sign("hello", sig));
    /* the id inside says which Pond: one for another Pond doesn't open as this one */
    std::string forged = text;
    size_t at = forged.find(made.id);
    CHECK(at != std::string::npos);
    forged[at] = forged[at] == 'a' ? 'b' : 'a';
    std::ofstream(dir + "/pond.key") << forged;
    CHECK(!load_key(dir, k, err, secret));
    std::ofstream(dir + "/pond.key") << text;
    /* only the secret now, then plain again */
    CHECK(rewrap_key(dir, pass, secret, err));
    CHECK(!load_key(dir, k, err, pass) && load_key(dir, k, err, secret));
    CHECK(rewrap_key(dir, secret, none, err) && !key_wrapped(dir));
    CHECK(load_key(dir, k, err) && k.id == made.id);
    /* where the secret comes from */
    Unlock got;
    std::ofstream(dir + "/secret") << "from a file, long enough\n";
    CHECK(unlock_from_env(dir + "/secret", false, got, err) && got.secret == "from a file, long enough" && got.passphrase.empty());
    setenv("POND_UNLOCK_SECRET", "from the environment, long", 1);
    Unlock env;
    CHECK(unlock_from_env("", false, env, err) && env.secret == "from the environment, long");
    unsetenv("POND_UNLOCK_SECRET");
    CHECK(!unlock_from_env(dir + "/missing", false, got, err));
    std::filesystem::remove_all(dir);
}

/* A locked Pond's key (ezp2p/pond#60): it proves itself without being opened; a member's Puddle's key opens it once allowed. */
static void key_locked()
{
    char tmpl[] = "/tmp/pond-key-XXXXXX";
    std::string dir = mkdtemp(tmpl), err, kind, kw;
    PondKey made, k;
    LockedKey lk;
    Unlock none, secret, other;
    secret.secret = "a container secret, long enough";
    other.secret = "another secret, long enough too";
    CHECK(create_key(dir, made, err));
    CHECK(!read_locked(dir, lk, err) && !allow_unlock(dir, std::string(52, 'a'), true, err)); /* plain: never locked */
    CHECK(rewrap_key(dir, none, secret, err) && read_locked(dir, lk, err));
    CHECK(lk.id == made.id && !memcmp(lk.pub, made.pub, 32) && lk.kid.size() == 32 && lk.chain.empty());
    CHECK(wrapping_key(dir, secret, kind, kw, err) && kind == "secret" && kw.size() == 32 && !wrapping_key(dir, other, kind, kw, err));
    Unlock by;
    CHECK(wrapping_key(dir, secret, by.kind, by.kw, err) && load_key(dir, k, err, by) && k.id == made.id && k.opened_by.empty());
    /* a Puddle's */
    const std::string ann(52, 'a'), ben(52, 'b');
    unsigned char mine[32];
    CHECK(random_bytes(mine, 32));
    CHECK(load_key(dir, k, err, secret) && !set_unlocker(dir, k, ann, mine, err)); /* not allowed */
    CHECK(allow_unlock(dir, ann, true, err) && allow_unlock(dir, ben, true, err) && allow_unlock(dir, ben, false, err));
    CHECK(unlockers(dir).size() == 1 && !unlockers(dir)[ann]);
    CHECK(set_unlocker(dir, k, ann, mine, err) && !set_unlocker(dir, k, ben, mine, err) && unlockers(dir)[ann]);
    Unlock puddle, wrong;
    puddle.kind = wrong.kind = "puddle";
    puddle.kw.assign((const char *)mine, 32);
    wrong.kw.assign(32, 'x');
    PondKey k2;
    CHECK(load_key(dir, k2, err, puddle) && k2.id == made.id && k2.opened_by == ann && !load_key(dir, k2, err, wrong));
    wrong.kind = "secret", wrong.kw = puddle.kw; /* only as the kind it is */
    CHECK(!load_key(dir, k2, err, wrong));
    /* wrapped for something else: they still open it. The key replaced: allowed, but to be set up again. */
    CHECK(rewrap_key(dir, secret, other, err) && load_key(dir, k2, err, puddle));
    std::string b1, b2;
    CHECK(make_backup_key(b1) && make_backup_key(b2) && start_chain(dir, other, b1, err) && replace_key(dir, other, b1, b2, err));
    CHECK(!load_key(dir, k2, err, puddle) && unlockers(dir).count(ann) && !unlockers(dir)[ann]);
    CHECK(!set_unlocker(dir, k, ann, mine, err)); /* a pondd with the old key can't put the old seed there */
    LockedKey now;
    CHECK(read_locked(dir, now, err) && now.id == made.id && now.kid != lk.kid && !now.chain.empty());
    /* stopped halfway through replacing: the certificate says which key is the one, and it is finished without opening it */
    std::filesystem::copy_file(dir + "/pond.key", dir + "/pond.key.next");
    CHECK(load_key(dir, k, err, other));
    std::ifstream f(dir + "/pond.key");
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()), old = text;
    old.replace(old.find(hex(k.pub, 32)), 64, hex(made.pub, 32));
    std::ofstream(dir + "/pond.key") << old;
    LockedKey again;
    CHECK(read_locked(dir, again, err) && again.kid == now.kid && !std::filesystem::exists(dir + "/pond.key.next"));
    /* from before this: no unlock key, until it is started opened once */
    size_t u = text.find("\"unlock\":{");
    CHECK(u != std::string::npos);
    std::string before = text;
    before.replace(u, 10, "\"unlocx\":{");
    before.replace(u, 8, "\"unlocx\"");
    std::ofstream(dir + "/pond.key") << before;
    CHECK(!read_locked(dir, again, err) && load_key(dir, k, err, other) && ensure_unlock_key(dir, k, err) && read_locked(dir, again, err));
    std::filesystem::remove_all(dir);
}

int main()
{
    key_locked();
    sealing();
    key_at_rest();
    key_replaced();
    /* ---- encodings (RFC 4648 test vectors) ---- */
    const unsigned char foobar[] = "foobar";
    CHECK(base32(foobar, 6) == "mzxw6ytboi");
    CHECK(base64(foobar, 6) == "Zm9vYmFy" && base64(foobar, 5) == "Zm9vYmE=" && base64(foobar, 4) == "Zm9vYg==");
    unsigned char out[6];
    CHECK(unbase64("Zm9vYg==", out, 4) && !memcmp(out, "foob", 4));
    CHECK(!unbase64("Zm9vYh==", out, 4)); /* stray bits */
    CHECK(!unbase64("Zm9vYg=", out, 4) && !unbase64("Zm9v Yg==", out, 4) && !unbase64("Zm9vYmE=", out, 4));
    CHECK(unhex("00ff10", out, 3) && out[1] == 0xff && !unhex("00FF10", out, 3));

    /* ---- text ---- */
    std::string t;
    CHECK(clean_text("  hi\r\nthere\x01  ", 100, true, t) && t == "hi\nthere");
    CHECK(clean_text("a\nb\tc", 100, false, t) && t == "a b c");
    CHECK(clean_text("\xff\xfe", 100, false, t) && t == "\xef\xbf\xbd\xef\xbf\xbd"); /* bad bytes become U+FFFD */
    CHECK(clean_text("\xc0\xaf", 100, false, t) && t == "\xef\xbf\xbd\xef\xbf\xbd");  /* overlong */
    CHECK(clean_text(std::string(4000, 'x') + "   ", 4000, false, t) && !clean_text(std::string(4001, 'x'), 4000, false, t));
    CHECK(clean_text("é", 1, false, t) && t == "é"); /* characters, not bytes */

    /* ---- key chains ---- */
    Identity ann;
    ChainHead h;
    CHECK(chain_ok(ann.chain, &h) && h.id == ann.id && h.seq == 0 && !memcmp(h.sign_pub, ann.sign.pub, 32));
    CHECK(id_valid(ann.id) && key_id(h.sign_pub) == ann.kid());
    std::string first = ann.chain;
    ann.roll_keys();
    ann.roll_keys();
    CHECK(chain_ok(ann.chain, &h) && h.id == ann.id && h.seq == 2 && !memcmp(h.sign_pub, ann.sign.pub, 32)); /* the id stays */
    CHECK(chain_ok(ann.chain + "\n\n")); /* blank lines are skipped */

    Identity ben;
    CHECK(!chain_ok(""));
    CHECK(!chain_ok("not json\n"));
    CHECK(!chain_ok(with_line(first, 0, [](std::string &l) { replace(l, "\"seq\":0", "\"seq\":1"); }))); /* the signature covers it */
    CHECK(!chain_ok(with_line(first, 0, [](std::string &l) { replace(l, "\"ts\":", "\"ts\": "); })));    /* exact bytes */
    CHECK(!chain_ok(with_line(ann.chain, 1, [&](std::string &l) { replace(l, "\"sig_roll\":\"", "\"sig_roll\":\"A"); })));
    CHECK(!chain_ok(first + ben.chain)); /* someone else's record does not follow on */
    {
        /* records out of order, or one left out */
        std::string a = with_line(ann.chain, 1, [](std::string &l) { l = ""; });
        CHECK(!chain_ok(a));
    }
    {
        /* a roll signed by a roll key nobody committed to: what a thief with only the daily keys could make */
        Identity thief = ben;
        thief.roll.make();
        thief.roll_keys();
        CHECK(!chain_ok(thief.chain));
    }

    /* ---- request signatures ---- */
    Identity cat;
    const std::string pond_id = ben.id, target = "/pond/v1/channels/1/send", body = "{\"text\":\"hi\"}";
    Replay replay;
    KeyLookup lookup = [&](const std::string &id, const std::string &kid, unsigned char pub[32]) {
        if (id != cat.id || kid != cat.kid())
            return false;
        memcpy(pub, cat.sign.pub, 32);
        return true;
    };
    ReqSig r;
    std::string header = cat.signature("POST", target, body, pond_id);
    CHECK(parse_reqsig(header, r) && r.id == cat.id && r.kid == cat.kid());
    CHECK(authenticate(header, "POST", target, body, pond_id, lookup, replay, wall_ms(), r) == Authn::OK);
    CHECK(authenticate(header, "POST", target, body, pond_id, lookup, replay, wall_ms(), r) == Authn::REPLAYED);
    header = cat.signature("POST", target, body, pond_id);
    CHECK(authenticate(header, "POST", target, body + " ", pond_id, lookup, replay, wall_ms(), r) == Authn::REJECT); /* the body */
    CHECK(authenticate(header, "POST", target + "?x=1", body, pond_id, lookup, replay, wall_ms(), r) == Authn::REJECT);
    CHECK(authenticate(header, "GET", target, body, pond_id, lookup, replay, wall_ms(), r) == Authn::REJECT);
    CHECK(authenticate(header, "POST", target, body, ann.id, lookup, replay, wall_ms(), r) == Authn::REJECT); /* someone else's */
    CHECK(authenticate(header, "POST", target, body, pond_id, lookup, replay, wall_ms() + 6 * 60 * 1000, r) == Authn::SKEW);
    header = ben.signature("POST", target, body, pond_id);
    CHECK(authenticate(header, "POST", target, body, pond_id, lookup, replay, wall_ms(), r) == Authn::REJECT); /* unknown sender */
    CHECK(!parse_reqsig("v1 id=" + cat.id + "; ts=1; kid=x; nonce=x; sig=x", r));                             /* out of order */
    header = cat.signature("GET", "/pond/v1/info", "", pond_id);
    CHECK(!parse_reqsig(header + " ", r) && parse_reqsig(header, r));

    return finish("identity_test");
}
