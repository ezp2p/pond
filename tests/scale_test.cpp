/* Several pondds serving one Pond (docs/scaling.md): one database, one data folder, and Redis (or Valkey) for what they share.
 * Members are served by whichever a request reaches: what is begun at one is finished at another. Voice is in voice_test.
 * Skipped without a valkey-server or redis-server on the PATH. */

#include "harness.h"

#include <puddle_proto.h>

using namespace pond;

static std::string join_body(const Identity &who, const std::string &invite, const char *name)
{
    return "{\"invite\":" + jstr(invite) + ",\"chain\":" + jstr(who.chain) + ",\"profile\":{\"display_name\":\"" + name + "\"}}";
}

static int status_of(PondProc &p, const Identity &who, const std::string &target, const std::string &body)
{
    return p.call(&who, "POST", target, body).status;
}

/* Events after `cursor` at `p` until `want` is among them */
static bool hears(PondProc &p, const Identity &who, int64_t cursor, const std::string &want)
{
    std::string all;
    return until([&] {
        const Reply a = p.call(&who, "GET", "/pond/v1/events?after=" + std::to_string(cursor));
        all += a.body;
        if (a.status == 200 && !has(a.body, "\"events\":[]"))
            cursor = num_of(a.body, "cursor");
        return has(all, want);
    }, 10000);
}

/* A join with a passphrase (the protocol's spec/15), begun at one pondd and finished at another: the status of the end */
static int passphrase_join(PondProc &begin, PondProc &end, const std::string &phrase)
{
    unsigned char w[32], x[32], pa[PP_PAKE_SHARE_LEN], pb[PP_PAKE_SHARE_LEN];
    if (pp_pake_password(phrase.c_str(), w) != 0 || pp_pake_scalar(x) != 0 || pp_pake_share(0, w, x, pa) != 0)
        return -1;
    const Reply a = https(begin.port, "POST", "/join/v1/start", "{\"pa\":\"" + hex(pa, sizeof pa) + "\",\"hint\":\"\"}");
    const Json::Value v = parse(a.body);
    pp_pake_keys k;
    if (a.status != 200 || !unhex(v["offers"][0].asString(), pb, sizeof pb) ||
        pp_pake_finish(0, w, x, pa, pb, PP_JOIN_ID_CLIENT, PP_JOIN_ID_SERVER, &k) != 0)
        return -1;
    return https(end.port, "POST", "/join/v1/finish",
                 "{\"s\":\"" + v["s"].asString() + "\",\"proofs\":[\"" + hex(k.ca, sizeof k.ca) + "\"]}")
        .status;
}

int main()
{
    TestDb db;
    if (!db.start()) {
        fprintf(stderr, "cannot start a MariaDB for the test\n");
        return 1;
    }
    TestRedis redis;
    if (!redis.start(db.dir)) {
        printf("scale_test: skipped (no valkey-server or redis-server)\n");
        return 77;
    }
    PondProc one(db), two(db);
    one.extra = redis.yaml();
    CHECK(one.init("Big Pond", 1000));
    std::string out;
    CHECK(one.ctl("invite create 2>/dev/null", &out) == 0);
    const std::string token = out.substr(out.find("invite=") + 7, 26);
    CHECK(one.ctl("invite passphrase correct horse battery staple", &out) == 0);

    /* ---- started together on a database to be upgraded: one does it ---- */
    {
        std::string tables;
        CHECK(db.sql("DROP DATABASE pond; CREATE DATABASE pond") == 0);
        two.twin(one);
        one.pid = spawn({std::string(POND_BIN_DIR) + "/pondd", "-c", one.conf}, one.conf + ".log");
        CHECK(two.up());
        CHECK(until([&] { return port_open(one.port); }, 20000));
        CHECK(db.sql("SELECT COUNT(*) FROM schema_version", &tables) == 0 && has(tables, "1"));
        two.down();
        one.down();
        CHECK(db.sql("DROP DATABASE pond; CREATE DATABASE pond") == 0);
        std::filesystem::remove_all(one.dir);
    }
    CHECK(one.init("Big Pond", 1000));
    CHECK(one.ctl("invite create 2>/dev/null", &out) == 0);
    const std::string invite = out.substr(out.find("invite=") + 7, 26);
    CHECK(one.ctl("invite passphrase correct horse battery staple", &out) == 0);
    two.twin(one);
    CHECK(one.up() && two.up());
    const std::string P = one.id, ch = one.channel("general");
    const std::string send = "/pond/v1/channels/" + ch + "/send";

    Identity ann, ben, cat;
    CHECK(one.call(&ann, "POST", "/pond/v1/join", join_body(ann, invite, "Ann"), "*").status == 200);
    CHECK(two.call(&ben, "POST", "/pond/v1/join", join_body(ben, invite, "Ben"), "*").status == 200);
    CHECK(one.call(&cat, "POST", "/pond/v1/join", join_body(cat, invite, "Cat"), "*").status == 200);
    CHECK(two.call(&ann, "GET", "/pond/v1/info").status == 200);
    const int64_t c = num_of(one.call(&ann, "GET", "/pond/v1/info").body, "cursor");

    /* ---- a passphrase join's two steps ---- */
    CHECK(passphrase_join(one, two, "correct horse battery staple") == 200);

    /* ---- a request taken by one is not taken again by another ---- */
    {
        const std::string target = "/pond/v1/channels/" + ch + "/typing";
        unsigned char raw[16], enc[32], key[32];
        random_bytes(raw, sizeof raw);
        const std::string nonce = base64(raw, sizeof raw);
        Hpke ctx;
        CHECK(hpke_sender(one.seal_pub, seal_info(cat.id, P, nonce), enc, ctx) && answer_key(ctx, key));
        const std::vector<std::string> headers = {
            "X-Puddle-Seal: v1 kid=" + sha256_hex(std::string_view((const char *)one.seal_pub, 32)) + "; enc=" + base64(enc, 32),
            "Content-Type: application/puddle-sealed",
            "X-Puddle-Signature: " + cat.signature("POST", target, "", P, 0, nonce)};
        CHECK(https(one.port, "POST", target, "", headers).status == 204);
        CHECK(https(two.port, "POST", target, "", headers).status == 401);
    }

    /* ---- messages, and who is typing ---- */
    {
        Reply got;
        std::thread w([&] { got = two.call(&ben, "GET", "/pond/v1/events?after=" + std::to_string(c)); });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        CHECK(status_of(one, ann, send, "{\"text\":\"across\"}") == 200);
        w.join();
        CHECK(hears(two, ben, c, "across"));
        std::thread t([&] { got = two.call(&ben, "GET", "/pond/v1/events?after=999999999"); });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        CHECK(one.call(&ann, "POST", "/pond/v1/channels/" + ch + "/typing").status == 204);
        t.join();
        CHECK(has(got.body, "{\"kind\":\"typing\",\"data\":{\"channel\":" + ch + ",\"member\":\"" + ann.id + "\"}}"));
    }

    /* ---- direct messages ---- */
    const std::string L(64, 'a'), K(64, 'b'), E = std::string(43, 'A') + "=";
    auto letter = [&](const std::string &to, const std::string &id) {
        return "{\"to\":\"" + to + "\",\"id\":\"" + id + "\",\"kid\":\"" + K + "\",\"enc\":\"" + E + "\",\"sealed\":\"c2VhbGVk\"}";
    };
    {
        /* Ben follows through the second; Ann writes through the first */
        Reply got;
        std::thread w([&] { got = two.call(&ben, "GET", "/pond/v1/events?after=999999999"); });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const Reply a = one.call(&ann, "POST", "/pond/v1/dms/send", letter(ben.id, L));
        CHECK(a.status == 200 && has(a.body, "\"relayed\":true"));
        w.join();
        CHECK(has(got.body, "\"kind\":\"dm\"") && has(got.body, "\"from\":\"" + ann.id + "\""));
    }
    {
        /* someone not following yet: the sender hears when they are back, wherever each of them is */
        std::this_thread::sleep_for(std::chrono::seconds(16)); /* Cat's last request is long enough ago */
        Reply a = one.call(&ann, "POST", "/pond/v1/dms/send", letter(cat.id, std::string(64, 'c')));
        CHECK(a.status == 200 && has(a.body, "\"relayed\":false"));
        two.call(&cat, "GET", "/pond/v1/events?after=999999999");
        a = one.call(&ann, "GET", "/pond/v1/events?after=999999999");
        CHECK(has(a.body, "\"kind\":\"dm_back\"") && has(a.body, cat.id));
    }
    {
        /* a file's piece: asked at one, sent to the other */
        CHECK(two.call(&ann, "GET", "/pond/v1/events?after=999999999").status == 200);
        Reply got;
        std::thread w([&] { got = one.call(&ben, "GET", "/pond/v1/dms/files/" + L + "/0/hashes?from=" + ann.id); });
        CHECK(hears(two, ann, 999999999, "\"kind\":\"dm_want\""));
        const std::string bytes("the\0hashes, any bytes \xff\r\n", 26);
        CHECK(two.call(&ann, "POST", "/pond/v1/dms/files/" + L + "/0/hashes?to=" + ben.id, bytes).status == 204);
        w.join();
        CHECK(got.status == 200 && got.body == bytes);
    }

    /* ---- one limit, not one each ---- */
    {
        int refused = 0;
        for (int i = 0; i < 30; i++)
            refused += has((i % 2 ? two : one).call(&cat, "POST", "/pond/v1/dms/send", letter(ann.id, std::string(64, 'd'))).body, "slow_down");
        CHECK(refused > 10);
    }

    /* ---- one goes, and then Redis: the Pond still answers ---- */
    two.down();
    CHECK(status_of(one, ann, send, "{\"text\":\"one left\"}") == 200);
    stop(redis.pid);
    CHECK(status_of(one, ann, send, "{\"text\":\"no redis\"}") == 200);
    CHECK(one.call(&ben, "GET", "/pond/v1/info").status == 200);

    return finish("scale_test");
}
