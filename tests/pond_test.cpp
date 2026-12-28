/* A real pondd against a real MariaDB, with requests signed by member identities (harness.h): joining with invites of each
 * kind, channels, messages, waiting for events, leaving and being removed, and that every failed check looks like an unknown
 * path. The admin's side is pondctl. */

#include "harness.h"

#include <fstream>
#include <algorithm>
#include <thread>
#include <map>
#include <mutex>
#include <set>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <drogon/utils/Utilities.h>
#include "seal.h"
#include "identity.h"
#include "reqsig.h"

using namespace pond;

/* The Pond's key, as a member's Puddle learns it from a join: hex in `pond.key`, and its id the base32 of its SHA-256. */
static unsigned char pond_pub[32];

/* What a member's Puddle makes of the receipt on `r` (the Puddle Protocol, spec/02-signatures.md). */
static Receipt receipt(const Reply &r, const std::string &pond_id)
{
    return check_receipt(r.receipt, pond_id, pond_pub, r.nonce, r.status, r.raw); /* over the answer as sent: sealed */
}

static std::string join_body(const Identity &who, const std::string &invite, const char *name)
{
    std::string profile = name ? std::string("{\"display_name\":\"") + name + "\"}" : "null";
    return "{\"invite\":" + jstr(invite) + ",\"chain\":" + jstr(who.chain) + ",\"profile\":" + profile + "}";
}

/* The token in the link `pondctl invite create` prints. */
static std::string invite(PondProc &p, const std::string &args)
{
    std::string out;
    p.ctl("invite create " + args + " 2>/dev/null", &out);
    size_t at = out.find("invite=");
    return at == std::string::npos ? "" : out.substr(at + 7, 26);
}

/* Stripe, as far as the shop uses it (shop.cpp): prices, payment links, the checkout sessions of a link, and a link closed. A
 * link is paid when the test says so. Plain HTTP on 127.0.0.1, which pond.yaml's shop.stripe_api allows for this. */
struct FakeStripe {
    int fd = -1;
    unsigned port = 0;
    std::thread th;
    std::mutex mu;
    std::vector<std::string> seen;           /* "METHOD path body" */
    std::map<std::string, std::string> orders; /* link id: the order it is for */
    std::set<std::string> paid, closed;
    int links = 0;

    bool start()
    {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, (sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0)
            return false;
        socklen_t len = sizeof a;
        getsockname(fd, (sockaddr *)&a, &len);
        port = ntohs(a.sin_port);
        th = std::thread([this] { serve(); });
        return true;
    }
    ~FakeStripe()
    {
        if (fd >= 0) {
            shutdown(fd, SHUT_RDWR);
            close(fd);
        }
        if (th.joinable())
            th.join();
    }
    static std::string field(const std::string &form, const std::string &key)
    {
        for (size_t p = 0; p < form.size();) {
            size_t e = form.find('&', p);
            if (e == std::string::npos)
                e = form.size();
            std::string pair = form.substr(p, e - p);
            size_t eq = pair.find('=');
            if (eq != std::string::npos && drogon::utils::urlDecode(pair.substr(0, eq)) == key)
                return drogon::utils::urlDecode(pair.substr(eq + 1));
            p = e + 1;
        }
        return "";
    }
    void serve()
    {
        for (;;) {
            int c = accept(fd, nullptr, nullptr);
            if (c < 0)
                return;
            std::string req;
            char buf[8192];
            ssize_t n;
            size_t want = std::string::npos;
            while ((n = recv(c, buf, sizeof buf, 0)) > 0) {
                req.append(buf, n);
                size_t h = req.find("\r\n\r\n");
                if (h != std::string::npos && want == std::string::npos) {
                    size_t cl = req.find("content-length: ");
                    if (cl == std::string::npos)
                        cl = req.find("Content-Length: ");
                    want = h + 4 + (cl == std::string::npos || cl > h ? 0 : strtoul(req.c_str() + cl + 16, nullptr, 10));
                }
                if (want != std::string::npos && req.size() >= want)
                    break;
            }
            const size_t sp = req.find(' '), sp2 = req.find(' ', sp + 1), h = req.find("\r\n\r\n");
            const std::string method = req.substr(0, sp), target = req.substr(sp + 1, sp2 - sp - 1),
                              body = h == std::string::npos ? "" : req.substr(h + 4);
            const bool good = req.find("Bearer sk_test_good") != std::string::npos;
            int status = 200;
            std::string out;
            {
                std::lock_guard<std::mutex> g(mu);
                seen.push_back(method + " " + target + " " + body);
                const std::string path = target.substr(0, target.find('?')), query = target.find('?') == std::string::npos ? "" : target.substr(target.find('?') + 1);
                if (!good) {
                    status = 401, out = "{\"error\":{\"message\":\"Invalid API Key provided\"}}";
                } else if (method == "GET" && path == "/v1/payment_links") {
                    out = "{\"data\":[]}";
                } else if (method == "POST" && path == "/v1/prices") {
                    out = "{\"id\":\"price_" + std::to_string(seen.size()) + "\"}";
                } else if (method == "POST" && path == "/v1/payment_links") {
                    const std::string id = "plink_" + std::to_string(++links);
                    orders[id] = field(body, "metadata[pond_order]");
                    out = "{\"id\":\"" + id + "\",\"url\":\"https://buy.stripe.com/test_" + std::to_string(links) + "\"}";
                } else if (method == "POST" && path.rfind("/v1/payment_links/", 0) == 0) {
                    closed.insert(path.substr(18));
                    out = "{}";
                } else if (method == "GET" && path == "/v1/checkout/sessions") {
                    const std::string link = field(query, "payment_link");
                    out = paid.count(link) ? "{\"data\":[{\"status\":\"complete\",\"payment_status\":\"paid\",\"metadata\":{\"pond_order\":\"" + orders[link] + "\"}}]}"
                                           : std::string("{\"data\":[]}");
                } else {
                    status = 404, out = "{\"error\":{\"message\":\"no such route\"}}";
                }
            }
            const std::string reply = "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Type: application/json\r\nContent-Length: " +
                                      std::to_string(out.size()) + "\r\nConnection: close\r\n\r\n" + out;
            send(c, reply.data(), reply.size(), MSG_NOSIGNAL);
            close(c);
        }
    }
    bool saw(const std::string &part)
    {
        std::lock_guard<std::mutex> g(mu);
        for (auto &s : seen)
            if (s.find(part) != std::string::npos)
                return true;
        return false;
    }
};

int main()
{
    TestDb db;
    if (!db.start()) {
        fprintf(stderr, "cannot start a MariaDB for the test\n");
        return 1;
    }
    FakeStripe stripe;
    CHECK(stripe.start());
    PondProc pond(db);
    pond.extra = "shop:\n  stripe_api: http://127.0.0.1:" + std::to_string(stripe.port) + "\n";
    CHECK(pond.init("Test Pond", 300));
    std::string out;
    CHECK(pond.ctl("init Again", &out) != 0 && has(out, "already has a key")); /* never a second key */
    CHECK(pond.ctl("channel create general", &out) != 0 && has(out, "already a channel")); /* init made it */
    CHECK(pond.ctl("channel create 'Bad Name'") != 0);
    std::string two = invite(pond, "--uses 2"), forever = invite(pond, ""), soon = invite(pond, "--expires 1m");
    CHECK(two.size() == 26 && forever.size() == 26 && soon.size() == 26);
    CHECK(db.sql("UPDATE invites SET expires_ms = 1 WHERE token = '" + soon + "'") == 0); /* as if a minute had passed */
    CHECK(pond.up());
    const std::string P = pond.id;

    Identity ann, ben, cat, dan;

    /* ---- joining ---- */
    CHECK(pond.call(&ann, "POST", "/pond/v1/join", join_body(ann, "aaaaaaaaaaaaaaaaaaaaaaaaaa", "Ann"), "*").status == 404);
    CHECK(pond.call(&ann, "POST", "/pond/v1/join", join_body(ann, soon, "Ann"), "*").status == 404); /* expired */
    CHECK(pond.call(&ann, "POST", "/pond/v1/join", join_body(ann, two, "Ann"), P).status == 404); /* a first request is signed for "*" */
    CHECK(pond.call(nullptr, "POST", "/pond/v1/join", join_body(ann, two, "Ann"), "*").status == 404); /* unsigned */
    CHECK(pond.call(&ben, "POST", "/pond/v1/join", join_body(ann, two, "Ann"), "*").status == 404);   /* someone else's chain */
    Reply a = pond.call(&ann, "GET", "/pond/v1/info");
    CHECK(a.status == 404 && a.body == "{\"error\":\"not_found\"}"); /* not a member yet: just like a path that isn't there */

    a = pond.call(&ann, "POST", "/pond/v1/join", join_body(ann, two, "Ann"), "*");
    CHECK(a.status == 200);
    {
        /* the join's answer says who the Pond is, and is signed by that key; it came sealed, so only Ann could read it */
        std::string key = parse(a.body)["pond"]["key"].asString();
        unsigned char h[32];
        CHECK(unhex(key, pond_pub, 32));
        sha256(pond_pub, 32, h);
        CHECK(base32(h, 32) == P);
        CHECK(!a.receipt.empty() && receipt(a, P) == Receipt::OK);
        CHECK(a.type == SEALED_TYPE && a.raw.size() == a.body.size() + SEAL_TAG && !has(a.raw, "Test Pond"));
        unsigned char seal_pub[32];
        CHECK(unhex(parse(a.body)["pond"]["seal_key"].asString(), seal_pub, 32) && !memcmp(seal_pub, pond.seal_pub, 32));
        Reply changed = a;
        changed.raw += " ";
        CHECK(receipt(changed, P) == Receipt::BAD); /* covers the body */
        changed = a;
        changed.status = 404;
        CHECK(receipt(changed, P) == Receipt::BAD); /* and the status */
        changed = a;
        changed.nonce = "AAAAAAAAAAAAAAAAAAAAAA==";
        CHECK(receipt(changed, P) == Receipt::BAD); /* and is for this request only */
        CHECK(receipt(a, ann.id) == Receipt::WRONG_KEY);
    }
    CHECK(has(a.body, "\"name\":\"Test Pond\"") && has(a.body, "\"name\":\"general\"") && has(a.body, ann.id) &&
          has(a.body, "\"display_name\":\"Ann\""));
    CHECK(pond.call(&ann, "POST", "/pond/v1/join", join_body(ann, two, "Ann B"), "*").status == 200); /* again: spends nothing */
    CHECK(pond.call(&ben, "POST", "/pond/v1/join", join_body(ben, two, "Ben"), "*").status == 200);   /* the second use */
    CHECK(pond.call(&cat, "POST", "/pond/v1/join", join_body(cat, two, "Cat"), "*").status == 404);   /* used up */
    CHECK(pond.call(&cat, "POST", "/pond/v1/join", join_body(cat, forever, nullptr), "*").status == 200);
    CHECK(pond.ctl("invite revoke " + forever) == 0);
    CHECK(pond.call(&dan, "POST", "/pond/v1/join", join_body(dan, forever, "Dan"), "*").status == 404); /* revoked */
    CHECK(pond.ctl("invite list", &out) == 0 && has(out, "used up") && has(out, "revoked") && has(out, "expired"));

    /* many at the same moment, with one invite: each is let in or turned away, never a 500 (they meet on the invite's row,
     * and the database stops all but one: the others are tried again) */
    {
        const std::string many = invite(pond, ""), three = invite(pond, "--uses 3");
        std::vector<Identity> crowd(12);
        std::vector<int> got(crowd.size());
        std::vector<std::thread> ts;
        for (size_t i = 0; i < crowd.size(); i++)
            ts.emplace_back([&, i] {
                got[i] = pond.call(&crowd[i], "POST", "/pond/v1/join", join_body(crowd[i], i < 6 ? many : three, "Crowd"), "*").status;
            });
        for (auto &t : ts)
            t.join();
        int in = 0, turned = 0;
        for (size_t i = 0; i < crowd.size(); i++) {
            if (!(got[i] == 200 || (i >= 6 && got[i] == 404)))
                fprintf(stderr, "join %zu: %d\n", i, got[i]);
            CHECK(got[i] == 200 || (i >= 6 && got[i] == 404));
            (got[i] == 200 ? in : turned)++;
        }
        CHECK(in == 6 + 3 && turned == 3); /* all six with the open invite, three of the six with the one good three times */
        /* joins from strangers are limited (20 at once, then one each 100 ms): let the crowd's go by before the next */
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    }

    a = pond.call(&ann, "GET", "/pond/v1/info");
    CHECK(a.status == 200 && has(a.body, "Ann B"));
    CHECK(num_of(a.body, "protocol") == 17 && has(a.body, "\"features\":[\"files\",\"roles\",\"receipts\",\"sealed\""));
    CHECK(receipt(a, P) == Receipt::OK);
    Reply b;
    /* no receipt for what anyone may be told: a failed check, a join that did not work */
    b = pond.call(&dan, "GET", "/pond/v1/info");
    CHECK(b.status == 404 && b.receipt.empty());
    b = pond.call(&dan, "POST", "/pond/v1/join", join_body(dan, forever, "Dan"), "*");
    CHECK(b.status == 404 && b.receipt.empty());
    b = pond.call(&dan, "POST", "/pond/v1/join", "{\"invite\":1,\"chain\":" + jstr(dan.chain) + "}", "*");
    CHECK(b.status == 400 && b.receipt.empty());
    /* only sealed requests (spec/09): a member who sends one plain is told so; sealed to another key, nobody is anybody */
    pond.sealed = false;
    b = pond.call(&ann, "GET", "/pond/v1/info");
    CHECK(b.status == 400 && has(b.body, "not_sealed") && receipt(b, P) == Receipt::OK);
    pond.sealed = true;
    {
        unsigned char real[32];
        memcpy(real, pond.seal_pub, 32);
        pond.seal_pub[0] ^= 1;
        b = pond.call(&ann, "GET", "/pond/v1/info");
        CHECK(b.status == 404 && b.receipt.empty());
        memcpy(pond.seal_pub, real, 32);
    }
    /* a member's own 404 (a channel that isn't there) is the Pond's answer, and signed */
    b = pond.call(&ann, "GET", "/pond/v1/channels/999/messages");
    CHECK(b.status == 404 && has(b.body, "no_channel") && receipt(b, P) == Receipt::OK);
    int64_t cursor = num_of(a.body, "cursor");
    CHECK(cursor > 0);
    a = pond.call(&ann, "GET", "/pond/v1/members");
    CHECK(a.status == 200 && has(a.body, ben.id) && has(a.body, cat.id) && !has(a.body, dan.id));
    CHECK(pond.ctl("member list", &out) == 0 && has(out, "Ann B") && has(out, "(no profile)"));

    /* ---- messages ---- */
    std::string ch = pond.channel("general");
    std::string send = "/pond/v1/channels/" + ch + "/send";
    a = pond.call(&ann, "POST", send, "{\"text\":\"  hello, pond  \",\"nonce\":\"n1\"}");
    CHECK(a.status == 200 && has(a.body, "\"text\":\"hello, pond\"") && has(a.body, ann.id));
    int64_t first = num_of(a.body, "id");
    Reply dup = pond.call(&ann, "POST", send, "{\"text\":\"hello, pond\",\"nonce\":\"n1\"}");
    CHECK(dup.status == 200 && num_of(dup.body, "id") == first); /* the same nonce posts nothing new */
    CHECK(pond.call(&ben, "POST", send, "{\"text\":\"hi ann\\nhow are you\"}").status == 200);
    CHECK(pond.call(&ben, "POST", send, "{\"text\":\"   \"}").status == 400);
    CHECK(pond.call(&ben, "POST", send, "{\"text\":\"" + std::string(4001, 'x') + "\"}").status == 400);
    CHECK(pond.call(&ben, "POST", send, "{\"text\":42}").status == 400);
    CHECK(pond.call(&ben, "POST", send, "not json").status == 400);
    CHECK(pond.call(&ben, "POST", "/pond/v1/channels/999/send", "{\"text\":\"lost\"}").status == 404);
    CHECK(pond.call(&dan, "POST", send, "{\"text\":\"let me in\"}").status == 404);

    a = pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages");
    CHECK(a.status == 200 && has(a.body, "hi ann\\nhow are you") && a.body.find("hi ann") < a.body.find("hello, pond")); /* newest first */
    a = pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages?limit=1");
    CHECK(a.status == 200 && !has(a.body, "hello, pond"));
    a = pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages?before=" + std::to_string(first + 1));
    CHECK(a.status == 200 && has(a.body, "hello, pond") && !has(a.body, "hi ann"));
    CHECK(pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages?limit=101").status == 400);
    CHECK(pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages?sort=up").status == 400);
    CHECK(pond.call(&cat, "GET", "/pond/v1/channels/" + ch + "/messages?limit=1&limit=2").status == 400);

    /* a burst past the limit is told to slow down */
    int slowed = 0;
    for (int i = 0; i < 30; i++)
        slowed += pond.call(&cat, "POST", send, "{\"text\":\"spam " + std::to_string(i) + "\"}").status == 429;
    CHECK(slowed > 0);

    /* ---- events ---- */
    a = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(cursor));
    CHECK(a.status == 200 && has(a.body, "\"kind\":\"message\"") && has(a.body, "hello, pond") && has(a.body, "how are you"));
    int64_t next = num_of(a.body, "cursor");
    CHECK(next > cursor);
    a = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(next));
    while (a.status == 200 && !has(a.body, "\"events\":[]")) { /* the spam above, a page at a time */
        next = num_of(a.body, "cursor");
        a = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(next));
    }
    auto t0 = std::chrono::steady_clock::now();
    a = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(next));
    auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(a.status == 200 && has(a.body, "\"events\":[]") && waited >= 250); /* held, then empty */

    /* a request that is waiting is answered as soon as something happens, here from the admin's side */
    pond.down();
    CHECK(run("sed -i.bak 's/events_wait_ms: 300/events_wait_ms: 5000/' " + pond.conf) == 0);
    CHECK(pond.up());
    Reply woke;
    std::thread waiter([&] { woke = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(next)); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    t0 = std::chrono::steady_clock::now();
    CHECK(pond.ctl("channel create random --topic chat") == 0);
    waiter.join();
    waited = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(woke.status == 200 && has(woke.body, "\"kind\":\"channel\"") && has(woke.body, "\"name\":\"random\"") && waited < 2000);
    next = num_of(woke.body, "cursor");
    CHECK(pond.ctl("channel rename random off-topic") == 0);
    CHECK(pond.ctl("channel delete off-topic") == 0);
    CHECK(pond.ctl("channel delete off-topic") != 0);
    CHECK(until([&] {
        a = pond.call(&cat, "GET", "/pond/v1/events?after=" + std::to_string(next));
        return has(a.body, "off-topic") && has(a.body, "channel_deleted");
    }));

    /* ---- profiles, leaving, removing ---- */
    CHECK(pond.call(&ben, "POST", "/pond/v1/profile", "{\"profile\":{\"display_name\":\"Benjamin\"}}").status == 204);
    CHECK(pond.call(&ben, "POST", "/pond/v1/profile", "{\"profile\":\"not an object\"}").status == 400);
    CHECK(has(pond.call(&ann, "GET", "/pond/v1/members").body, "{\"display_name\":\"Benjamin\"}")); /* kept as sent */
    CHECK(pond.call(&ben, "POST", "/pond/v1/leave").status == 204);
    CHECK(pond.call(&ben, "GET", "/pond/v1/info").status == 404);
    CHECK(!has(pond.call(&ann, "GET", "/pond/v1/members").body, ben.id));
    CHECK(pond.ctl("member remove " + cat.id) == 0);
    CHECK(pond.ctl("member remove " + cat.id) != 0);
    CHECK(pond.call(&cat, "GET", "/pond/v1/info").status == 404);
    a = pond.call(&ann, "GET", "/pond/v1/channels/" + ch + "/messages");
    CHECK(has(a.body, "how are you")); /* what they said stays */

    /* ---- keys ---- */
    Identity before = ann;
    ann.roll_keys();
    CHECK(pond.call(&before, "GET", "/pond/v1/info").status == 200);
    CHECK(pond.call(&ann, "GET", "/pond/v1/info").status == 404); /* not until the Pond hears of the new key */
    CHECK(pond.call(&ann, "POST", "/pond/v1/keys", "{\"chain\":" + jstr(ann.chain) + "}").status == 204);
    CHECK(pond.call(&ann, "GET", "/pond/v1/info").status == 200);
    CHECK(pond.call(&before, "GET", "/pond/v1/info").status == 404); /* a retired key starts nothing */
    CHECK(pond.call(&ann, "POST", "/pond/v1/keys", "{\"chain\":" + jstr(before.chain) + "}").status == 404); /* not by its own key */
    CHECK(pond.call(&dan, "POST", "/pond/v1/keys", "{\"chain\":" + jstr(dan.chain) + "}").status == 404);   /* not a member */

    /* ---- files ---- */
    {
        /* a file of two and a half chunks, its chunk hashes and its id as a Puddle makes them */
        std::string bytes(5 * (1 << 19), '\0');
        for (size_t i = 0; i < bytes.size(); i++)
            bytes[i] = (char)(i * 7 + i / 4099);
        std::string hashes;
        for (size_t at = 0; at < bytes.size(); at += 1 << 20) {
            unsigned char h[32];
            sha256(bytes.data() + at, std::min<size_t>(1 << 20, bytes.size() - at), h);
            hashes.append((const char *)h, 32);
        }
        std::string fid = sha256_hex(hashes), F = "/pond/v1/files/" + fid;
        std::string begin = "{\"size\":" + std::to_string(bytes.size()) + ",\"chunks\":\"" +
                            base64((const unsigned char *)hashes.data(), hashes.size()) + "\"}";
        CHECK(pond.call(&dan, "POST", "/pond/v1/join", join_body(dan, invite(pond, ""), "Dan"), "*").status == 200);
        a = pond.call(&ann, "GET", "/pond/v1/info");
        CHECK(has(a.body, "\"features\":[\"files\",\"roles\",\"receipts\",\"sealed\"") && has(a.body, "\"files\":{\"max_size\":26214400,\"chunk_size\":1048576"));
        CHECK(pond.ctl("files max-size 2M") == 0);
        a = pond.call(&ann, "POST", F, begin);
        CHECK(a.status == 413 && has(a.body, "\"max\":2097152")); /* over what the admin allows */
        CHECK(pond.ctl("files max-size off") == 0);
        CHECK(has(pond.call(&ann, "POST", F, begin).body, "files_off"));
        CHECK(pond.ctl("files max-size 10M") == 0 && pond.ctl("files", &out) == 0 && has(out, "10.0 MiB"));
        CHECK(pond.call(&ann, "POST", "/pond/v1/files/" + std::string(64, 'a'), begin).status == 400); /* not this file's hashes */
        a = pond.call(&ann, "POST", F, begin);
        CHECK(a.status == 200 && has(a.body, "\"missing\":[0,1,2]"));
        a = pond.call(&ann, "POST", send, "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a.bin\",\"mime\":\"x/y\"}]}");
        CHECK(a.status == 409 && has(a.body, "no_file")); /* not here whole yet */
        CHECK(pond.call(&ann, "POST", F + "/chunks/1", bytes.substr(0, 1 << 20)).status == 400); /* chunk 0's bytes */
        CHECK(pond.call(&ann, "POST", F + "/chunks/2", bytes.substr(2 << 20, 100)).status == 400);  /* too short */
        CHECK(pond.call(&ann, "POST", F + "/chunks/1", bytes.substr(1 << 20, 1 << 20)).status == 204);
        CHECK(has(pond.call(&ann, "POST", F, begin).body, "\"missing\":[0,2]")); /* picks up where it stopped */
        CHECK(pond.call(&dan, "GET", F + "/chunks").status == 404); /* not whole, and no message carries it */
        CHECK(pond.call(&ann, "POST", F + "/chunks/0", bytes.substr(0, 1 << 20)).status == 204);
        CHECK(pond.call(&ann, "POST", F + "/chunks/2", bytes.substr(2 << 20)).status == 204);
        CHECK(has(pond.call(&ann, "POST", F, begin).body, "\"missing\":[]"));
        CHECK(pond.call(&dan, "GET", F + "/chunks").status == 404); /* whole, but no message carries it yet */
        a = pond.call(&ann, "GET", F + "/chunks");
        CHECK(a.status == 200 && a.body == hashes); /* its sender may */
        a = pond.call(&ann, "POST", send, "{\"text\":\"a file\",\"files\":[{\"id\":\"" + fid +
                                           "\",\"name\":\"../a\\u0001.bin\",\"mime\":\"x/y\"}]}");
        CHECK(a.status == 400 && has(a.body, "bad_file")); /* no folders in a name */
        a = pond.call(&ann, "POST", send, "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a.bin\",\"mime\":\"Application/Thing\",\"w\":4,\"h\":3,"
                                           "\"preview\":\"AAAA\"}],\"nonce\":\"f1\"}");
        CHECK(a.status == 200 && has(a.body, "\"text\":\"\"") &&
              has(a.body, "\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a.bin\",\"mime\":\"application/thing\",\"size\":2621440,\"w\":4,\"h\":3,\"preview\":\"AAAA\"}]"));
        CHECK(pond.call(&ann, "POST", send, "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a.bin\",\"mime\":\"x/y\"}],\"nonce\":\"f1\"}").body == a.body);
        a = pond.call(&dan, "GET", "/pond/v1/channels/" + ch + "/messages?limit=1");
        CHECK(has(a.body, "\"name\":\"a.bin\"") && has(a.body, "\"size\":2621440"));
        CHECK(pond.call(&dan, "GET", F + "/chunks").body == hashes);
        std::string got;
        for (int n = 0; n < 3; n++) {
            Reply c = pond.call(&dan, "GET", F + "/chunks/" + std::to_string(n));
            CHECK(receipt(c, P) == Receipt::OK); /* over the bytes of the chunk */
            got += c.body;
        }
        CHECK(got == bytes);
        CHECK(pond.call(&dan, "GET", F + "/chunks/3").status == 404);
        CHECK(pond.call(&ben, "GET", F + "/chunks/0").status == 404); /* not a member */
        CHECK(pond.call(&dan, "GET", F + "/chunks/00").status == 404);
        std::string many = "{\"text\":\"x\",\"files\":[";
        for (int i = 0; i < 11; i++)
            many += std::string(i ? "," : "") + "{\"id\":\"" + fid + "\",\"name\":\"a\",\"mime\":\"x/y\"}";
        CHECK(pond.call(&ann, "POST", send, many + "]}").status == 400);

        /* which kinds may be sent */
        const std::string pdf = "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"A.PDF\",\"mime\":\"application/pdf\"}]}";
        const std::string exe = "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a.exe\",\"mime\":\"x/y\"}]}";
        CHECK(pond.ctl("files types allow 'image/*,.pdf'") == 0);
        a = pond.call(&ann, "POST", send, exe);
        CHECK(a.status == 409 && has(a.body, "file_type"));
        CHECK(pond.call(&ann, "POST", send, pdf).status == 200);
        CHECK(pond.ctl("files types deny .pdf") == 0);
        CHECK(has(pond.call(&ann, "POST", send, pdf).body, "file_type"));
        CHECK(pond.ctl("files types deny nonsense") != 0);
        CHECK(pond.ctl("files types any") == 0 && pond.call(&ann, "POST", send, exe).status == 200);

        /* a picture's thumbnail: a small file of its own, read and let go with the picture (protocol 17) */
        {
            const std::string small = "a small copy of the picture";
            unsigned char h[32];
            sha256(small.data(), small.size(), h);
            const std::string hs((const char *)h, 32), tid = sha256_hex(hs), T = "/pond/v1/files/" + tid;
            const std::string pic = "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"p.png\",\"mime\":\"image/png\",\"thumb\":\"" + tid + "\"}]}";
            a = pond.call(&ann, "POST", send, pic);
            CHECK(a.status == 409 && has(a.body, "no_file") && has(a.body, tid)); /* not here yet */
            CHECK(pond.call(&ann, "POST", T, "{\"size\":" + std::to_string(small.size()) + ",\"chunks\":\"" +
                                                 base64((const unsigned char *)hs.data(), hs.size()) + "\"}").status == 200);
            CHECK(pond.call(&ann, "POST", T + "/chunks/0", small).status == 204);
            CHECK(pond.call(&dan, "GET", T + "/chunks").status == 404); /* no message carries it yet */
            CHECK(pond.call(&ann, "POST", send, "{\"files\":[{\"id\":\"" + fid + "\",\"name\":\"a\",\"mime\":\"x/y\",\"thumb\":\"" + tid + "\"}]}").status == 400); /* pictures only */
            CHECK(pond.call(&ann, "POST", send, "{\"files\":[{\"id\":\"" + tid + "\",\"name\":\"p\",\"mime\":\"image/png\",\"thumb\":\"" + fid + "\"}]}").status == 400); /* too big for one */
            CHECK(pond.call(&ann, "POST", send, pic).status == 200);
            a = pond.call(&dan, "GET", "/pond/v1/channels/" + ch + "/messages?limit=1");
            CHECK(has(a.body, "\"thumb\":\"" + tid + "\",\"thumb_size\":" + std::to_string(small.size())));
            CHECK(pond.call(&dan, "GET", T + "/chunks/0").body == small);
            const std::string K = std::to_string(parse(a.body)["messages"][0]["id"].asInt64());
            CHECK(pond.ctl("message purge " + K + " --yes") == 0);
            CHECK(pond.call(&ann, "GET", T + "/chunks").status == 404); /* gone with its message */
        }

        /* a total: the oldest go, the messages stay, and the same file may be sent again */
        CHECK(pond.ctl("files total 1M") == 0);
        CHECK(pond.call(&dan, "GET", F + "/chunks/0").status == 404);
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/channels/" + ch + "/messages").body, fid));
        CHECK(pond.call(&ann, "POST", F, begin).status == 413); /* larger than everything may be */
        CHECK(pond.ctl("files total off") == 0);
        CHECK(has(pond.call(&ann, "POST", F, begin).body, "\"missing\":[0,1,2]"));

        /* who is typing: told to those following, not to the one writing */
        CHECK(pond.call(&dan, "GET", "/pond/v1/info").status == 200);
        const int64_t c = num_of(pond.call(&dan, "GET", "/pond/v1/info").body, "cursor");
        pond.call(&dan, "GET", "/pond/v1/events?after=" + std::to_string(c)); /* Dan is following */
        CHECK(pond.call(&ann, "POST", "/pond/v1/channels/" + ch + "/typing").status == 204);
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/events?after=" + std::to_string(c)).body,
                  "{\"kind\":\"typing\",\"data\":{\"channel\":" + ch + ",\"member\":\"" + ann.id + "\"}}"));
        CHECK(pond.call(&ann, "POST", "/pond/v1/channels/999999/typing").status == 404);
    }

    /* ---- roles: offered from pondctl, accepted in the app; rank decides who may act on whom ---- */
    {
        Identity eve;
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 200);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"ops\"}").status == 404); /* no role: no such route */
        CHECK(pond.ctl("member list", &out) == 0 && has(out, "member"));
        int64_t c0 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
        CHECK(pond.ctl("member offer Da operator < /dev/null", &out) != 0 && has(out, "nothing changed")); /* not confirmed */
        CHECK(pond.ctl("member offer nobody-at-all operator --yes") != 0);
        CHECK(pond.ctl("member offer Dan operator --yes", &out) == 0 && has(out, dan.id));
        a = pond.call(&dan, "GET", "/pond/v1/info");
        CHECK(has(a.body, "\"role\":\"member\"") && has(a.body, "\"offer\":{\"id\":"));
        int64_t offer = parse(a.body)["offer"]["id"].asInt64();
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"offer\":null"));
        a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c0));
        CHECK(a.status == 200 && !has(a.body, "role_offer") && !has(a.body, "reset") && num_of(a.body, "cursor") > c0); /* for Dan alone */
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/events?after=" + std::to_string(c0)).body, "\"kind\":\"role_offer\""));
        CHECK(pond.call(&ann, "POST", "/pond/v1/roles/answer", "{\"offer\":" + std::to_string(offer) + ",\"accept\":true}").status == 404);
        a = pond.call(&dan, "POST", "/pond/v1/roles/answer", "{\"offer\":" + std::to_string(offer) + ",\"accept\":true}");
        CHECK(a.status == 200 && has(a.body, "\"role\":\"operator\""));
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/members").body, "\"role\":\"operator\""));
        CHECK(pond.call(&dan, "POST", "/pond/v1/roles/answer", "{\"offer\":" + std::to_string(offer) + ",\"accept\":true}").status == 404); /* spent */

        /* an operator runs the Pond from the app */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"ops\",\"topic\":\"running things\"}").status == 204);
        a = pond.call(&dan, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"ops\"}");
        CHECK(a.status == 400 && has(a.body, "already a channel"));
        std::string ops = pond.channel("ops");
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + ops + "/edit", "{\"name\":\"operations\",\"topic\":\"t\"}").status == 204);
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"name\":\"operations\",\"topic\":\"t\""));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/pond", "{\"name\":\"Renamed\"}").status == 204);
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"name\":\"Renamed\""));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + ops + "/delete").status == 204);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + ops + "/delete").status == 404);

        /* an administrator, below an operator */
        CHECK(pond.ctl("member role Ann operator --yes", &out) != 0 && has(out, "offered, not given"));
        CHECK(pond.ctl("member offer " + ann.id + " administrator --yes") == 0);
        a = pond.call(&ann, "GET", "/pond/v1/info");
        offer = parse(a.body)["offer"]["id"].asInt64();
        CHECK(pond.call(&ann, "POST", "/pond/v1/roles/answer", "{\"offer\":" + std::to_string(offer) + ",\"accept\":true}").status == 200);
        a = pond.call(&ann, "POST", "/pond/v1/admin/members/" + dan.id + "/remove");
        CHECK(a.status == 409 && has(a.body, "outranked")); /* nobody acts on an operator from the app */
        CHECK(has(pond.call(&ann, "POST", "/pond/v1/admin/members/" + ann.id + "/remove").body, "not_yourself"));

        /* banning: out, and refused at the door until unbanned */
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/ban", "{\"reason\":\"spam\"}").status == 204);
        CHECK(pond.call(&eve, "GET", "/pond/v1/info").status == 404);
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 404);
        a = pond.call(&ann, "GET", "/pond/v1/admin/bans");
        CHECK(a.status == 200 && has(a.body, eve.id) && has(a.body, "\"reason\":\"spam\"") && has(a.body, "\"display_name\":\"Eve\""));
        CHECK(pond.ctl("member bans", &out) == 0 && has(out, eve.id) && has(out, "spam"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/bans/" + eve.id + "/unban").status == 204);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/bans/" + eve.id + "/unban").status == 404);
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 200);

        /* a ban for a time, and the list of them taken out and put back */
        CHECK(pond.ctl("member ban " + eve.id + " --for 1h --reason cool-off") == 0);
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 404);
        CHECK(pond.ctl("member bans", &out) == 0 && has(out, "until"));
        CHECK(pond.ctl("member bans export", &out) == 0 && has(out, "\"member\":\"" + eve.id + "\"") && has(out, "cool-off"));
        const std::string list = pond.conf + ".bans";
        std::ofstream(list) << out;
        CHECK(pond.ctl("member unban " + eve.id) == 0);
        CHECK(pond.ctl("member bans import " + list, &out) == 0 && has(out, "1 ban"));
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 404);
        std::ofstream(list) << "{\"member\":\"" << eve.id << "\",\"until\":1}\nnot a ban\n";
        CHECK(pond.ctl("member bans import " + list) != 0);
        CHECK(pond.ctl("member unban " + eve.id) == 0);
        std::ofstream(list) << "{\"member\":\"" << eve.id << "\",\"reason\":\"old\",\"until\":1}\n"; /* over already */
        CHECK(pond.ctl("member bans import " + list, &out) == 0 && has(out, "0 ban"));
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 200);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/remove").status == 204); /* a kick: back with an invite */
        CHECK(pond.call(&eve, "POST", "/pond/v1/join", join_body(eve, invite(pond, ""), "Eve"), "*").status == 200);

        /* ---- pictures: the icon, and pictures in members' profiles (docs/design.md, "Pictures") ---- */
        {
            const std::string png = std::string("\x89PNG\r\n\x1a\n", 8) + std::string(300, 'p'), H = sha256_hex(png);
            CHECK(pond.call(&eve, "POST", "/pond/v1/pictures", "not a picture at all").status == 400);
            CHECK(pond.call(&eve, "POST", "/pond/v1/pictures", std::string((1 << 20) + 1, 'x')).status == 404); /* over any body */
            a = pond.call(&eve, "POST", "/pond/v1/pictures", png);
            CHECK(a.status == 200 && has(a.body, "\"hash\":\"" + H + "\"") && has(a.body, "\"mime\":\"image/png\"") &&
                  has(a.body, "\"size\":308"));
            CHECK(pond.call(&dan, "GET", "/pond/v1/pictures/" + H).status == 404); /* sent, but nobody is shown it yet */
            std::string avatar = "{\"hash\":\"" + H + "\",\"mime\":\"image/png\",\"size\":308}";
            CHECK(pond.call(&eve, "POST", "/pond/v1/profile", "{\"profile\":{\"display_name\":\"Eve\",\"avatar\":" + avatar + "}}").status == 204);
            a = pond.call(&dan, "GET", "/pond/v1/pictures/" + H);
            CHECK(a.status == 200 && a.body == png && a.type == SEALED_TYPE);
            CHECK(pond.call(&ben, "GET", "/pond/v1/pictures/" + H).status == 404);              /* not a member */
            CHECK(pond.call(&dan, "GET", "/pond/v1/pictures/" + H.substr(0, 63) + "G").status == 404);
            CHECK(pond.call(&dan, "GET", "/pond/v1/pictures/" + std::string(64, 'a')).status == 404);

            /* the icon: an administrator's, from the app, or pondctl's */
            CHECK(has(pond.call(&eve, "GET", "/pond/v1/info").body, "\"icon\":null"));
            CHECK(pond.call(&eve, "POST", "/pond/v1/admin/icon", "{\"hash\":\"" + H + "\"}").status == 404); /* no role */
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/icon", "{\"hash\":\"" + std::string(64, 'b') + "\"}").status == 400); /* not sent */
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/icon", "{}").status == 400);
            int64_t c1 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/icon", "{\"hash\":\"" + H + "\"}").status == 204);
            CHECK(has(pond.call(&eve, "GET", "/pond/v1/info").body, "\"icon\":" + avatar));
            a = pond.call(&eve, "GET", "/pond/v1/events?after=" + std::to_string(c1));
            CHECK(has(a.body, "\"kind\":\"pond\"") && has(a.body, "\"icon\":" + avatar));
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/icon", "{\"hash\":null}").status == 204);
            CHECK(has(pond.call(&eve, "GET", "/pond/v1/info").body, "\"icon\":null"));
            const std::string gif = std::string("GIF89a") + std::string(50, 'g'), file = pond.dir + "/icon.gif";
            FILE *f = fopen(file.c_str(), "wb");
            CHECK(f && fwrite(gif.data(), 1, gif.size(), f) == gif.size() && fclose(f) == 0);
            CHECK(pond.ctl("icon " + file) == 0);
            CHECK(has(pond.call(&eve, "GET", "/pond/v1/info").body, "\"icon\":{\"hash\":\"" + sha256_hex(gif) + "\",\"mime\":\"image/gif\""));
            a = pond.call(&eve, "GET", "/pond/v1/pictures/" + sha256_hex(gif));
            CHECK(a.status == 200 && a.body == gif);
            CHECK(pond.ctl("icon /no/such/file", &out) != 0);
            CHECK(pond.ctl("log", &out) == 0 && has(out, "set_icon"));
        }

        /* ---- invites from the app: made with uses and an expiry, listed while they can be used, revoked ---- */
        {
            CHECK(pond.call(&eve, "GET", "/pond/v1/admin/invites").status == 404); /* no role */
            CHECK(pond.call(&eve, "POST", "/pond/v1/admin/invites/create", "{}").status == 404);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/create", "{\"uses\":0}").status == 400);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/create", "{\"uses\":\"two\"}").status == 400);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/create", "{\"expires\":1000}").status == 400); /* long past */
            int64_t soon = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count() + 3600 * 1000;
            a = pond.call(&ann, "POST", "/pond/v1/admin/invites/create", "{\"uses\":1,\"expires\":" + std::to_string(soon) + "}");
            CHECK(a.status == 200 && has(a.body, "\"uses\":0") && has(a.body, "\"max_uses\":1") && has(a.body, "\"expires\":" + std::to_string(soon)));
            std::string token = parse(a.body)["token"].asString(), link = parse(a.body)["link"].asString();
            CHECK(token.size() == 26 && link == "pond://127.0.0.1:" + std::to_string(pond.port) + "?invite=" + token + "&k=" + base32(pond.seal_pub, 32));
            a = pond.call(&dan, "POST", "/pond/v1/admin/invites/create", "{\"uses\":null,\"expires\":null}"); /* an operator too; forever */
            CHECK(a.status == 200 && has(a.body, "\"max_uses\":null") && has(a.body, "\"expires\":null"));
            std::string forever = parse(a.body)["token"].asString();
            a = pond.call(&ann, "GET", "/pond/v1/admin/invites");
            CHECK(a.status == 200 && has(a.body, token) && has(a.body, forever) && has(a.body, "\"link\":\"pond://"));
            /* used up: it works once, then is no longer listed */
            Identity fay;
            CHECK(pond.call(&fay, "POST", "/pond/v1/join", join_body(fay, token, "Fay"), "*").status == 200);
            CHECK(!has(pond.call(&ann, "GET", "/pond/v1/admin/invites").body, token));
            /* revoked: refused at the door, gone from the list, and revoking again is 404 */
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/" + forever + "/revoke").status == 204);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/" + forever + "/revoke").status == 404);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/aaaaaaaaaaaaaaaaaaaaaaaaaa/revoke").status == 404);
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/invites/short/revoke").status == 404);
            Identity gus;
            CHECK(pond.call(&gus, "POST", "/pond/v1/join", join_body(gus, forever, "Gus"), "*").status == 404);
            CHECK(!has(pond.call(&ann, "GET", "/pond/v1/admin/invites").body, forever));
            CHECK(pond.ctl("log", &out) == 0 && has(out, "invite_create") && has(out, "invite_revoke"));
            CHECK(pond.ctl("invite create", &out) == 0 && has(out, "pond://127.0.0.1:" + std::to_string(pond.port) + "?invite=")); /* pondctl's still */
            CHECK(pond.call(&fay, "POST", "/pond/v1/leave").status == 204);
        }

        /* ---- muting (docs/design.md, "Muting"): what they write is refused until it ends or they are unmuted ---- */
        {
            CHECK(pond.call(&eve, "POST", "/pond/v1/admin/members/" + ann.id + "/mute", "{}").status == 404); /* no role */
            CHECK(has(pond.call(&ann, "POST", "/pond/v1/admin/members/" + dan.id + "/mute", "{}").body, "outranked"));
            CHECK(has(pond.call(&ann, "POST", "/pond/v1/admin/members/" + ann.id + "/mute", "{}").body, "not_yourself"));
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/mute", "{\"until\":1000}").status == 400); /* past */
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/mute", "{\"until\":\"soon\"}").status == 400);
            CHECK(pond.call(&eve, "POST", send, "{\"text\":\"before\"}").status == 200);
            int64_t c2 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/mute", "{}").status == 204);
            a = pond.call(&eve, "POST", send, "{\"text\":\"muted?\"}");
            CHECK(a.status == 409 && has(a.body, "\"error\":\"muted\"") && has(a.body, "\"until\":null"));
            CHECK(has(pond.call(&dan, "GET", "/pond/v1/members").body, "\"muted\":{\"until\":null}"));
            CHECK(has(pond.call(&dan, "GET", "/pond/v1/events?after=" + std::to_string(c2)).body, "\"muted\":{\"until\":null}"));
            CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + eve.id + "/unmute").status == 204);
            CHECK(pond.call(&eve, "POST", send, "{\"text\":\"after\"}").status == 200);
            CHECK(!has(pond.call(&dan, "GET", "/pond/v1/members").body, "\"muted\":{"));
            int64_t later = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count() + 600000;
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + eve.id + "/mute", "{\"until\":" + std::to_string(later) + "}").status == 204);
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/members").body, "\"muted\":{\"until\":" + std::to_string(later) + "}"));
            CHECK(pond.call(&eve, "POST", send, "{\"text\":\"muted again\"}").status == 409);
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + eve.id + "/unmute").status == 204);
            CHECK(pond.ctl("log", &out) == 0 && has(out, "mute") && has(out, "unmute"));
        }

        /* ---- direct messages (docs/dms.md): relayed from memory, never kept; files a piece at a time ---- */
        {
            std::string tok = invite(pond, "--uses 3");
            Identity hal, ivy, jo;
            CHECK(pond.call(&hal, "POST", "/pond/v1/join", join_body(hal, tok, "Hal"), "*").status == 200);
            CHECK(pond.call(&ivy, "POST", "/pond/v1/join", join_body(ivy, tok, "Ivy"), "*").status == 200);
            CHECK(pond.call(&jo, "POST", "/pond/v1/join", join_body(jo, tok, "Jo"), "*").status == 200);
            a = pond.call(&hal, "GET", "/pond/v1/info");
            CHECK(has(a.body, "\"dms\",\"dm_files\"") && has(a.body, "\"dms\":{\"on\":true,\"files_max\":26214400}"));
            const int64_t hc = num_of(a.body, "cursor");
            CHECK(has(pond.call(&hal, "GET", "/pond/v1/members").body, "\"dms\":true"));
            /* a member's chain, to seal to them; a stranger's is nobody's */
            a = pond.call(&hal, "GET", "/pond/v1/members/" + ivy.id + "/chain");
            CHECK(a.status == 200 && parse(a.body)["chain"].asString() == ivy.chain);
            CHECK(pond.call(&hal, "GET", "/pond/v1/members/" + Identity().id + "/chain").status == 404);
            CHECK(has(pond.call(&ivy, "GET", "/pond/v1/dms/files/" + std::string(64, 'a') + "/0/0?from=" + jo.id).body, "away")); /* Jo's Puddle isn't following */
            const std::string L(64, 'a'), K(64, 'b'), E = std::string(43, 'A') + "=";
            auto letter = [&](const std::string &to, const std::string &id) {
                return "{\"to\":\"" + to + "\",\"id\":\"" + id + "\",\"kid\":\"" + K + "\",\"enc\":\"" + E + "\",\"sealed\":\"c2VhbGVk\"}";
            };
            CHECK(pond.call(&hal, "POST", "/pond/v1/dms/send", letter("short", L)).status == 400);
            CHECK(pond.call(&hal, "POST", "/pond/v1/dms/send", letter(Identity().id, L)).status == 404); /* not a member */
            CHECK(pond.call(&hal, "POST", "/pond/v1/dms/send", letter(hal.id, L)).status == 404);        /* themself */
            /* Ivy's Puddle isn't following: not relayed, and nothing kept. When it asks for events, Hal's is told she's back. */
            a = pond.call(&hal, "POST", "/pond/v1/dms/send", letter(ivy.id, L));
            CHECK(a.status == 200 && has(a.body, "\"relayed\":false"));
            a = pond.call(&ivy, "GET", "/pond/v1/events?after=" + std::to_string(hc));
            CHECK(a.status == 200 && !has(a.body, "\"kind\":\"dm\""));
            a = pond.call(&hal, "GET", "/pond/v1/events?after=" + std::to_string(hc));
            CHECK(has(a.body, "\"kind\":\"dm_back\"") && has(a.body, "\"member\":\"" + ivy.id + "\"") && num_of(a.body, "cursor") >= hc);
            {
                std::string n;
                CHECK(db.sql("SELECT COUNT(*) FROM events WHERE kind LIKE 'dm%'", &n) == 0 && has(n, "0")); /* none stored */
            }
            /* now she is: relayed, to her alone, from memory */
            a = pond.call(&hal, "POST", "/pond/v1/dms/send", letter(ivy.id, L));
            CHECK(a.status == 200 && has(a.body, "\"relayed\":true"));
            a = pond.call(&ivy, "GET", "/pond/v1/events?after=" + std::to_string(hc));
            CHECK(has(a.body, "\"kind\":\"dm\"") && has(a.body, "\"from\":\"" + hal.id + "\"") && has(a.body, "\"sealed\":\"c2VhbGVk\""));
            CHECK(!has(pond.call(&jo, "GET", "/pond/v1/events?after=" + std::to_string(hc)).body, "\"kind\":\"dm\""));
            CHECK(!has(pond.call(&ivy, "GET", "/pond/v1/events?after=" + std::to_string(hc)).body, "\"kind\":\"dm\"")); /* once */
            /* a request held open is woken by a letter */
            {
                Reply got;
                std::thread w([&] { got = pond.call(&ivy, "GET", "/pond/v1/events?after=999999999"); });
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                auto t1 = std::chrono::steady_clock::now();
                CHECK(pond.call(&hal, "POST", "/pond/v1/dms/send", letter(ivy.id, std::string(64, 'c'))).status == 200);
                w.join();
                CHECK(has(got.body, std::string(64, 'c')) &&
                      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t1).count() < 2000);
            }
            /* a file's piece: Ivy asks, Hal's Puddle is told and sends it, Ivy gets it */
            {
                Reply got;
                std::thread w([&] { got = pond.call(&ivy, "GET", "/pond/v1/dms/files/" + L + "/0/hashes?from=" + hal.id); });
                bool asked = false;
                CHECK(until([&] {
                    a = pond.call(&hal, "GET", "/pond/v1/events?after=999999999");
                    return asked = has(a.body, "\"kind\":\"dm_want\"") && has(a.body, "\"part\":\"hashes\"") && has(a.body, "\"to\":\"" + ivy.id + "\"");
                }));
                CHECK(pond.call(&jo, "POST", "/pond/v1/dms/files/" + L + "/0/hashes?to=" + ivy.id, "nope").status == 404); /* not who was asked */
                CHECK(pond.call(&hal, "POST", "/pond/v1/dms/files/" + L + "/0/hashes?to=" + ivy.id, "the hashes").status == 204);
                w.join();
                CHECK(asked && got.status == 200 && got.body == "the hashes");
                CHECK(pond.call(&hal, "POST", "/pond/v1/dms/files/" + L + "/0/hashes?to=" + ivy.id, "again").status == 404); /* taken */
                CHECK(pond.call(&ivy, "GET", "/pond/v1/dms/files/" + L + "/0/99999?from=" + hal.id).status == 400); /* past the largest file */
            }
            /* taking none: refused, and everyone is told */
            CHECK(pond.call(&jo, "POST", "/pond/v1/dms/settings", "{\"accept\":false}").status == 200);
            CHECK(has(pond.call(&hal, "GET", "/pond/v1/members").body, "\"dms\":false"));
            a = pond.call(&hal, "POST", "/pond/v1/dms/send", letter(jo.id, L));
            CHECK(a.status == 409 && has(a.body, "not_accepted"));
            CHECK(pond.call(&jo, "POST", "/pond/v1/dms/settings", "{\"accept\":true}").status == 200);
            /* the admin turns them off for the whole Pond, and files on their own */
            CHECK(pond.ctl("dms off") == 0);
            CHECK(!has(pond.call(&hal, "GET", "/pond/v1/info").body, "\"dms\",") && has(pond.call(&hal, "GET", "/pond/v1/info").body, "\"on\":false"));
            CHECK(has(pond.call(&hal, "POST", "/pond/v1/dms/send", letter(ivy.id, L)).body, "dms_off"));
            CHECK(pond.ctl("dms on") == 0 && pond.ctl("dms files max-size off") == 0);
            a = pond.call(&hal, "GET", "/pond/v1/info");
            CHECK(has(a.body, "\"dms\"]") || has(a.body, "\"dms\","));
            CHECK(!has(a.body, "dm_files") && has(a.body, "\"files_max\":0"));
            CHECK(has(pond.call(&ivy, "GET", "/pond/v1/dms/files/" + L + "/0/0?from=" + hal.id).body, "files_off"));
            CHECK(pond.ctl("dms", &out) == 0 && has(out, "on") && has(out, "no files"));
            CHECK(pond.ctl("dms files max-size 25M") == 0);
            /* one a second, ten at once */
            int refused = 0;
            for (int i = 0; i < 15; i++)
                refused += has(pond.call(&jo, "POST", "/pond/v1/dms/send", letter(hal.id, L)).body, "slow_down");
            CHECK(refused >= 3);
            /* someone who leaves can't be written to */
            CHECK(pond.call(&jo, "POST", "/pond/v1/leave").status == 204);
            CHECK(pond.call(&hal, "POST", "/pond/v1/dms/send", letter(jo.id, std::string(64, 'd'))).status == 404);
        }

        /* taking a role away, and the record */
        CHECK(pond.ctl("member role " + ann.id + " member --yes") == 0);
        CHECK(pond.call(&ann, "GET", "/pond/v1/admin/bans").status == 404);
        CHECK(pond.ctl("log 200", &out) == 0 && has(out, "offer_role") && has(out, "accept_role") && has(out, "ban") && has(out, "channel_create"));
    }

    /* ---- roles for channels, and the channels' order (docs/design.md, "Roles for channels") ---- */
    {
        /* Dan is an operator; Ann and Fay are members */
        Identity fay;
        CHECK(pond.call(&fay, "POST", "/pond/v1/join", join_body(fay, invite(pond, ""), "Fay"), "*").status == 200);
        auto channel_id = [&](Identity &who, const std::string &name) -> int64_t {
            const Json::Value info = parse(pond.call(&who, "GET", "/pond/v1/info").body); /* kept: a range over a temporary's member dangles */
            for (const auto &c : info["channels"])
                if (c["name"].asString() == name)
                    return c["id"].asInt64();
            return 0;
        };
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/roles/create", "{\"name\":\"Mods\"}").status == 404); /* no rank */
        a = pond.call(&dan, "POST", "/pond/v1/admin/roles/create", "{\"name\":\"Mods\"}");
        CHECK(a.status == 200 && has(a.body, "\"name\":\"Mods\""));
        const std::string mods = std::to_string(num_of(a.body, "id"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/create", "{\"name\":\"Mods\"}").status == 400); /* taken */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/create", "{\"name\":\"  \"}").status == 400);
        CHECK(has(pond.call(&fay, "GET", "/pond/v1/info").body, "\"roles\":[{\"id\":" + mods + ",\"name\":\"Mods\",\"color\":null,\"hoist\":false,\"permissions\":[]}]"));

        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"staff\"}").status == 204);
        const int64_t staff = channel_id(dan, "staff");
        const std::string S = std::to_string(staff);
        CHECK(staff > 0 && channel_id(ann, "staff") == staff); /* open to everyone at first */
        int64_t c0 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/channels/" + S + "/roles", "{\"roles\":[" + mods + "]}").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + S + "/roles", "{\"roles\":[999999]}").status == 404); /* no such role */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + S + "/roles", "{\"roles\":[" + mods + "]}").status == 204);
        CHECK(channel_id(ann, "staff") == 0 && channel_id(fay, "staff") == 0 && channel_id(dan, "staff") == staff);
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/info").body, "\"roles\":[" + mods + "],\"overrides\":"));
        CHECK(pond.call(&ann, "GET", "/pond/v1/channels/" + S + "/messages").status == 404);
        CHECK(pond.call(&ann, "POST", "/pond/v1/channels/" + S + "/send", "{\"text\":\"let me in\"}").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/channels/" + S + "/send", "{\"text\":\"for mods only\"}").status == 200);
        a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c0));
        CHECK(has(a.body, "\"kind\":\"channels\"") && !has(a.body, "staff") && !has(a.body, "for mods only")); /* what Ann sees now */
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/events?after=" + std::to_string(c0)).body, "for mods only"));

        /* given the role, Ann sees it; Fay still does not */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + ann.id + "/roles", "{\"roles\":[999999]}").status == 404);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + ann.id + "/roles", "{\"roles\":[" + mods + "]}").status == 404);
        int64_t c1 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + ann.id + "/roles", "{\"roles\":[" + mods + "," + mods + "]}").status == 204);
        CHECK(channel_id(ann, "staff") == staff && channel_id(fay, "staff") == 0);
        CHECK(pond.call(&ann, "GET", "/pond/v1/channels/" + S + "/messages").status == 200);
        a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c1));
        CHECK(has(a.body, "\"kind\":\"channels\"") && has(a.body, "staff") && has(a.body, "\"roles\":[" + mods + "]")); /* hers */
        CHECK(!has(pond.call(&fay, "GET", "/pond/v1/events?after=" + std::to_string(c1)).body, "staff"));
        CHECK(has(pond.call(&fay, "GET", "/pond/v1/members").body, "\"roles\":[" + mods + "]"));

        /* renamed, then the order */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/" + mods + "/edit", "{\"name\":\"Moderators\"}").status == 204);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/999999/edit", "{\"name\":\"x\"}").status == 404);
        CHECK(has(pond.call(&fay, "GET", "/pond/v1/info").body, "\"name\":\"Moderators\""));
        std::vector<int64_t> order;
        const Json::Value info = parse(pond.call(&dan, "GET", "/pond/v1/info").body);
        for (const auto &c : info["channels"])
            order.push_back(c["id"].asInt64());
        CHECK(order.size() >= 2 && order.back() == staff);
        std::reverse(order.begin(), order.end());
        std::string list;
        for (int64_t id : order)
            list += (list.empty() ? "" : ",") + std::to_string(id);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/channels/order", "{\"channels\":[" + list + "]}").status == 404); /* no rank */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/order", "{\"channels\":[" + S + "]}").status == 409); /* not all */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/order", "{\"channels\":[" + list + "," + S + "]}").status == 409);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/order", "{\"channels\":[" + list + "]}").status == 204);
        CHECK(parse(pond.call(&ann, "GET", "/pond/v1/info").body)["channels"][0]["id"].asInt64() == staff);
        CHECK(parse(pond.call(&fay, "GET", "/pond/v1/info").body)["channels"][0]["id"].asInt64() == order[1]); /* staff left out */

        /* deleting the role leaves the channel to operators and administrators; then open to everyone */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/" + mods + "/delete").status == 204);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/roles/" + mods + "/delete").status == 404);
        CHECK(channel_id(ann, "staff") == 0 && has(pond.call(&dan, "GET", "/pond/v1/info").body, "\"roles\":[],\"overrides\":"));
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/members").body, "\"roles\":[]"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + S + "/roles", "{\"roles\":null}").status == 204);
        CHECK(channel_id(fay, "staff") == staff);
        CHECK(pond.ctl("log", &out) == 0 && has(out, "role_create") && has(out, "channel_overrides") && has(out, "channel_order"));

        /* ---- what roles let members do, and their order (docs/design.md, "Permissions") ---- */
        /* Dan is an operator; Ann and Fay are members, from above; Gil joins */
        Identity gil;
        CHECK(pond.call(&gil, "POST", "/pond/v1/join", join_body(gil, invite(pond, ""), "Gil"), "*").status == 200);
        const std::string R = "/pond/v1/admin/roles/";
        auto made = [&](Identity &who, const std::string &body) -> std::string {
            Reply r = pond.call(&who, "POST", R + "create", body);
            return r.status == 200 ? std::to_string(num_of(r.body, "id")) : "";
        };
        a = pond.call(&dan, "POST", R + "create", "{\"name\":\"Keepers\",\"color\":\"#FF8800\",\"hoist\":true,"
                                                    "\"permissions\":[\"mute_members\",\"kick_members\",\"manage_roles\"]}");
        CHECK(a.status == 200 && has(a.body, "\"color\":\"#ff8800\",\"hoist\":true,\"permissions\":[\"manage_roles\",\"kick_members\",\"mute_members\"]"));
        const std::string K = std::to_string(num_of(a.body, "id"));
        CHECK(pond.call(&dan, "POST", R + "create", "{\"name\":\"x\",\"permissions\":[\"fly\"]}").status == 400);
        CHECK(pond.call(&dan, "POST", R + "create", "{\"name\":\"x\",\"color\":\"red\"}").status == 400);
        const std::string H = made(dan, "{\"name\":\"Helpers\"}");
        CHECK(!H.empty());

        /* Ann, a Keeper, may mute and kick members below her, and nothing else */
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/mute", "{}").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + ann.id + "/roles", "{\"roles\":[" + K + "]}").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/mute", "{}").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/unmute").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/ban", "{}").status == 404); /* not hers */
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"annex\"}").status == 404);
        CHECK(pond.call(&ann, "GET", "/pond/v1/admin/invites").status == 404);
        a = pond.call(&ann, "POST", "/pond/v1/admin/members/" + dan.id + "/mute", "{}");
        CHECK(a.status == 409 && has(a.body, "outranked")); /* an operator */

        /* she makes and gives roles below her own, with only what she may do */
        CHECK(pond.call(&ann, "POST", R + "create", "{\"name\":\"Bouncers\",\"permissions\":[\"ban_members\"]}").status == 409);
        const std::string G = made(ann, "{\"name\":\"Greeters\",\"permissions\":[\"mute_members\"]}");
        CHECK(!G.empty());
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/roles", "{\"roles\":[" + K + "]}").status == 409);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/roles", "{\"roles\":[" + G + "]}").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + ann.id + "/roles", "{\"roles\":[]}").status == 409); /* hers is not below */
        a = pond.call(&fay, "POST", "/pond/v1/admin/members/" + ann.id + "/mute", "{}");
        CHECK(a.status == 409 && has(a.body, "outranked")); /* Greeters are below Keepers */
        CHECK(pond.call(&fay, "POST", "/pond/v1/admin/members/" + gil.id + "/mute", "{}").status == 204);
        CHECK(pond.call(&fay, "POST", "/pond/v1/admin/members/" + gil.id + "/unmute").status == 204);
        CHECK(pond.call(&ann, "POST", R + K + "/edit", "{\"color\":null}").status == 409);
        CHECK(pond.call(&ann, "POST", R + G + "/edit", "{\"permissions\":[\"mute_members\",\"ban_members\"]}").status == 409);
        CHECK(pond.call(&ann, "POST", R + G + "/edit", "{\"color\":\"#00aa00\",\"hoist\":true}").status == 204);
        CHECK(has(pond.call(&gil, "GET", "/pond/v1/info").body, "\"name\":\"Greeters\",\"color\":\"#00aa00\",\"hoist\":true"));

        /* the order: highest first; she moves only roles below hers */
        int64_t c2 = num_of(pond.call(&gil, "GET", "/pond/v1/info").body, "cursor");
        CHECK(pond.call(&ann, "POST", R + "order", "{\"roles\":[" + G + "," + K + "," + H + "]}").status == 409);
        CHECK(pond.call(&ann, "POST", R + "order", "{\"roles\":[" + K + "," + G + "]}").status == 409); /* not all */
        CHECK(pond.call(&ann, "POST", R + "order", "{\"roles\":[" + K + "," + G + "," + H + "]}").status == 204);
        const Json::Value rinfo = parse(pond.call(&gil, "GET", "/pond/v1/info").body);
        CHECK(rinfo["roles"].size() == 3 && std::to_string(rinfo["roles"][1]["id"].asInt64()) == G);
        CHECK(has(pond.call(&gil, "GET", "/pond/v1/events?after=" + std::to_string(c2)).body, "\"kind\":\"role_order\""));

        /* a member with no role is below everyone; a Keeper can't be deleted by one */
        CHECK(pond.call(&ann, "POST", R + K + "/delete").status == 409);
        CHECK(pond.call(&ann, "POST", R + H + "/delete").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + gil.id + "/remove").status == 204);
        CHECK(pond.call(&dan, "POST", R + K + "/delete").status == 204);
        CHECK(pond.call(&ann, "POST", "/pond/v1/admin/members/" + fay.id + "/mute", "{}").status == 404); /* not a Keeper now */
        CHECK(pond.call(&dan, "POST", R + G + "/delete").status == 204);
        CHECK(pond.ctl("log", &out) == 0 && has(out, "role_order"));

        /* ---- pages, and the banner (docs/design.md, "Pages") ---- */
        const std::string PG = "/pond/v1/admin/pages/";
        CHECK(pond.call(&fay, "POST", PG + "create", "{\"title\":\"Rules\"}").status == 404); /* not hers to make */
        a = pond.call(&dan, "POST", PG + "create", "{\"title\":\"Rules\",\"body\":\"# Rules\\n\\nBe kind. See #general.\"}");
        CHECK(a.status == 200 && has(a.body, "\"title\":\"Rules\",\"kind\":\"markdown\""));
        const std::string P1 = std::to_string(num_of(a.body, "id"));
        a = pond.call(&dan, "POST", PG + "create", "{\"title\":\"Shop\",\"kind\":\"bazaar\"}");
        CHECK(a.status == 400 && has(a.body, "unknown_kind"));
        CHECK(pond.call(&dan, "POST", PG + "create", "{\"title\":\" \"}").status == 400);
        CHECK(has(pond.call(&fay, "GET", "/pond/v1/info").body, "\"pages\":[{\"id\":" + P1 + ",\"title\":\"Rules\",\"kind\":\"markdown\""));
        a = pond.call(&fay, "GET", "/pond/v1/pages/" + P1);
        CHECK(a.status == 200 && has(a.body, "Be kind. See #general.") && has(a.body, "\"files\":[]") && has(a.body, "\"updated_by\":\"" + dan.id));
        CHECK(pond.call(&fay, "GET", "/pond/v1/pages/999999").status == 404);

        /* Fay, a Scribe, may manage pages: a file sent first, then carried by the page, which every member may fetch */
        const std::string SC = made(dan, "{\"name\":\"Scribes\",\"permissions\":[\"manage_pages\"]}");
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + fay.id + "/roles", "{\"roles\":[" + SC + "]}").status == 204);
        const std::string guide = "a guide, in a file of its own";
        unsigned char gh[32];
        sha256(guide.data(), guide.size(), gh);
        const std::string ghashes((const char *)gh, 32), gid = sha256_hex(ghashes), GF = "/pond/v1/files/" + gid;
        CHECK(pond.call(&fay, "POST", GF, "{\"size\":" + std::to_string(guide.size()) + ",\"chunks\":\"" + base64(gh, 32) + "\"}").status == 200);
        CHECK(pond.call(&fay, "POST", GF + "/chunks/0", guide).status == 204);
        CHECK(pond.call(&ann, "GET", GF + "/chunks").status == 404); /* nothing carries it yet */
        a = pond.call(&fay, "POST", PG + P1 + "/edit", "{\"files\":[{\"id\":\"" + std::string(64, 'c') + "\",\"name\":\"x\",\"mime\":\"x/y\"}]}");
        CHECK(a.status == 409 && has(a.body, "no_file"));
        CHECK(pond.call(&fay, "POST", PG + P1 + "/edit", "{\"files\":[{\"id\":\"" + gid + "\",\"name\":\"guide.txt\",\"mime\":\"text/plain\"}]}").status == 204);
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/pages/" + P1).body, "\"files\":[{\"id\":\"" + gid + "\",\"name\":\"guide.txt\",\"mime\":\"text/plain\",\"size\":29}]"));
        CHECK(pond.call(&ann, "GET", GF + "/chunks").status == 200);

        /* the order, and deleting */
        int64_t c3 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
        a = pond.call(&fay, "POST", PG + "create", "{\"title\":\"Servers\"}");
        const std::string P2 = std::to_string(num_of(a.body, "id"));
        CHECK(pond.call(&fay, "POST", PG + "order", "{\"pages\":[" + P2 + "]}").status == 409); /* not all */
        CHECK(pond.call(&fay, "POST", PG + "order", "{\"pages\":[" + P2 + "," + P1 + "]}").status == 204);
        CHECK(parse(pond.call(&ann, "GET", "/pond/v1/info").body)["pages"][0]["id"].asInt64() == std::stoll(P2));
        a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c3));
        CHECK(has(a.body, "\"kind\":\"page\"") && has(a.body, "\"kind\":\"page_order\""));
        CHECK(pond.call(&fay, "POST", PG + P2 + "/delete").status == 204);
        CHECK(pond.call(&ann, "GET", "/pond/v1/pages/" + P2).status == 404);
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c3)).body, "\"kind\":\"page_deleted\""));

        /* the banner: a picture, over the Pond's name; for whoever may manage the Pond */
        {
            const std::string png = std::string("\x89PNG\r\n\x1a\n", 8) + std::string(400, 'b'), BH = sha256_hex(png);
            CHECK(pond.call(&dan, "POST", "/pond/v1/pictures", png).status == 200);
            CHECK(pond.call(&fay, "POST", "/pond/v1/admin/banner", "{\"hash\":\"" + BH + "\"}").status == 404); /* not a Scribe's */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/banner", "{\"hash\":\"" + BH + "\"}").status == 204);
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"banner\":{\"hash\":\"" + BH));
            CHECK(pond.call(&ann, "GET", "/pond/v1/pictures/" + BH).status == 200);
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/banner", "{\"hash\":null}").status == 204);
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"banner\":null"));
        }
        CHECK(pond.call(&dan, "POST", R + SC + "/delete").status == 204);
        CHECK(pond.ctl("log", &out) == 0 && has(out, "page_create") && has(out, "page_order") && has(out, "set_banner"));

        /* role colours (docs/design.md, "Role colours"): each member's own choice, unless the Pond makes everyone's */
        {
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"role_colors\":\"choice\""));
            int64_t c4 = num_of(pond.call(&ann, "GET", "/pond/v1/info").body, "cursor");
            CHECK(pond.call(&fay, "POST", "/pond/v1/role_color", "{\"use\":1}").status == 400);
            a = pond.call(&fay, "POST", "/pond/v1/role_color", "{\"use\":true}");
            CHECK(a.status == 200 && has(a.body, "\"use\":true"));
            a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c4));
            CHECK(has(a.body, "\"kind\":\"member\"") && has(a.body, "\"id\":\"" + fay.id) && has(a.body, "\"role_color\":true"));
            CHECK(pond.call(&fay, "POST", "/pond/v1/admin/role_colors", "{\"enforced\":true}").status == 404); /* not hers to say */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/role_colors", "{\"enforced\":true}").status == 204);
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"role_colors\":\"enforced\""));
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(c4)).body, "\"kind\":\"pond\""));
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/role_colors", "{\"enforced\":false}").status == 204);
            CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"role_colors\":\"choice\""));
            CHECK(pond.call(&fay, "POST", "/pond/v1/role_color", "{\"use\":false}").status == 200);
            CHECK(pond.ctl("log", &out) == 0 && has(out, "set_role_colors"));
        }

        /* ---- permissions for everyone and for each channel (protocol 13, docs/design.md, "Permissions") ---- */
        Identity kim, lee;
        CHECK(pond.call(&kim, "POST", "/pond/v1/join", join_body(kim, invite(pond, ""), "Kim"), "*").status == 200);
        CHECK(pond.call(&lee, "POST", "/pond/v1/join", join_body(lee, invite(pond, ""), "Lee"), "*").status == 200);
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/info").body,
                  "\"everyone\":{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\",\"add_reactions\"]}"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/create", "{\"name\":\"news\"}").status / 100 == 2);
        const int64_t news = channel_id(dan, "news");
        const std::string NEWS = "/pond/v1/admin/channels/" + std::to_string(news) + "/overrides";
        const std::string W = made(dan, "{\"name\":\"Writers\"}");
        CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"send_messages\"]}]}").status == 204);
        CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"manage_pond\"]}]}").status == 400);
        CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"fly\"]}]}").status == 400);
        CHECK(pond.call(&kim, "POST", NEWS, "{\"overrides\":[]}").status == 404); /* not his */
        const std::string NS = "/pond/v1/channels/" + std::to_string(news) + "/send";
        a = pond.call(&kim, "POST", NS, "{\"text\":\"hi\"}");
        CHECK(a.status == 409 && has(a.body, "no_permission"));
        CHECK(pond.call(&dan, "POST", NS, "{\"text\":\"news\"}").status == 200); /* a rank may do everything */
        CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"send_messages\"]},{\"role\":" + W +
                                                ",\"allow\":[\"send_messages\"],\"deny\":[]}]}").status == 204);
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/info").body, "\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"send_messages\"]},{\"role\":" + W));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + kim.id + "/roles", "{\"roles\":[" + W + "]}").status == 204);
        CHECK(pond.call(&kim, "POST", NS, "{\"text\":\"a writer\"}").status == 200);
        CHECK(pond.call(&lee, "POST", NS, "{\"text\":\"no\"}").status == 409);
        /* hidden from everyone but Writers */
        CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"view_channels\"]},{\"role\":" + W +
                                                ",\"allow\":[\"view_channels\"],\"deny\":[]}]}").status == 204);
        CHECK(channel_id(lee, "news") == 0 && channel_id(kim, "news") == news);
        CHECK(pond.call(&lee, "POST", NS, "{\"text\":\"no\"}").status == 404);
        /* what everyone may do: no sending anywhere, until it is given back */
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone", "{\"permissions\":[\"view_channels\",\"connect\"]}").status == 204);
        a = pond.call(&lee, "POST", "/pond/v1/channels/" + std::to_string(channel_id(lee, "general")) + "/send", "{\"text\":\"x\"}");
        CHECK(a.status == 409 && has(a.body, "no_permission"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone", "{\"permissions\":[\"bogus\"]}").status == 400);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone",
                        "{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\"]}").status == 204);
        CHECK(pond.call(&lee, "POST", "/pond/v1/channels/" + std::to_string(channel_id(lee, "general")) + "/send", "{\"text\":\"x\"}").status == 200);
        /* everyone may now manage invites: Lee sees the route */
        CHECK(pond.call(&lee, "GET", "/pond/v1/admin/invites").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone",
                        "{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\",\"manage_invites\"]}").status == 204);
        CHECK(pond.call(&lee, "GET", "/pond/v1/admin/invites").status == 200);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone",
                        "{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\"]}").status == 204);

        /* ---- editing and deleting messages, and the message log (protocol 14, docs/design.md, "Editing and deleting messages") ---- */
        {
            a = pond.call(&kim, "GET", "/pond/v1/info");
            CHECK(has(a.body, "\"protocol\":17") && has(a.body, "\"message_edits\""));
            const int64_t gen = channel_id(kim, "general");
            const std::string GC = "/pond/v1/channels/" + std::to_string(gen);
            /* a small file, sent whole, for a message to carry */
            const std::string fbytes = "the frog's own picture";
            unsigned char fh[32];
            sha256(fbytes.data(), fbytes.size(), fh);
            const std::string fhashes((const char *)fh, 32), fid = sha256_hex(fhashes), FF = "/pond/v1/files/" + fid;
            CHECK(pond.call(&kim, "POST", FF, "{\"size\":" + std::to_string(fbytes.size()) + ",\"chunks\":\"" + base64(fh, 32) + "\"}").status == 200);
            CHECK(pond.call(&kim, "POST", FF + "/chunks/0", fbytes).status == 204);
            const int64_t e0 = num_of(pond.call(&lee, "GET", "/pond/v1/info").body, "cursor");
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"frist\",\"files\":[{\"id\":\"" + fid + "\",\"name\":\"frog.png\",\"mime\":\"image/png\"}]}");
            CHECK(a.status == 200);
            const std::string M = std::to_string(num_of(a.body, "id")), GM = GC + "/messages/" + M;
            CHECK(pond.call(&lee, "GET", FF + "/chunks").status == 200); /* a message carries it: every member may fetch it */

            /* only its author edits it; the text is cleaned as a send's is */
            CHECK(pond.call(&lee, "POST", GM + "/edit", "{\"text\":\"mine now\"}").status == 404);
            CHECK(pond.call(&dan, "POST", GM + "/edit", "{\"text\":\"mine now\"}").status == 404); /* not even a rank */
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"text\":\"" + std::string(4001, 'x') + "\"}").status == 400);
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"text\":42}").status == 400);
            CHECK(pond.call(&kim, "POST", GC + "/messages/999999/edit", "{\"text\":\"x\"}").status == 404);
            CHECK(pond.call(&kim, "POST", "/pond/v1/channels/" + std::to_string(news) + "/messages/" + M + "/edit", "{\"text\":\"x\"}").status == 404);
            a = pond.call(&kim, "POST", GM + "/edit", "{\"text\":\"  first  \"}");
            CHECK(a.status == 200 && has(a.body, "\"text\":\"first\"") && has(a.body, "\"edited\":") && has(a.body, "frog.png"));
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"text\":\"first\"}").body == a.body); /* the same: nothing changes */
            a = pond.call(&lee, "GET", GC + "/messages?limit=5");
            CHECK(has(a.body, "\"text\":\"first\"") && has(a.body, "\"edited\":") && !has(a.body, "frist"));
            /* the events: an edit, and what was said of it before now says it as it reads */
            a = pond.call(&lee, "GET", "/pond/v1/events?after=" + std::to_string(e0));
            CHECK(has(a.body, "\"kind\":\"message\"") && has(a.body, "\"kind\":\"message_edited\"") && !has(a.body, "frist"));
            const int64_t e1 = num_of(a.body, "cursor");

            /* dropping its file: the text may then not be empty, and an edit never adds one */
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"text\":\"\",\"files\":[]}").status == 400);
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"files\":[\"" + std::string(64, 'b') + "\"]}").status == 400);
            CHECK(pond.call(&kim, "POST", GM + "/edit", "{\"files\":\"no\"}").status == 400);
            a = pond.call(&kim, "POST", GM + "/edit", "{\"text\":\"first, no frog\",\"files\":[]}");
            CHECK(a.status == 200 && !has(a.body, "frog.png") && has(a.body, "first, no frog"));
            CHECK(pond.call(&lee, "GET", FF + "/chunks").status == 404); /* nothing live carries it now */
            CHECK(pond.call(&kim, "GET", FF + "/chunks").status == 200);  /* its sender still may */

            /* the log: for whoever may view it there, with every text it had and the files then */
            CHECK(pond.call(&lee, "GET", GC + "/log").status == 404);
            CHECK(pond.call(&lee, "GET", GM + "/versions").status == 404);
            const std::string MOD = made(dan, "{\"name\":\"Moderators\",\"permissions\":[\"manage_messages\",\"view_message_log\"]}");
            CHECK(has(pond.call(&lee, "GET", "/pond/v1/info").body, "\"manage_messages\",\"view_message_log\"]"));
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + lee.id + "/roles", "{\"roles\":[" + MOD + "]}").status == 204);
            a = pond.call(&lee, "GET", GM + "/versions");
            CHECK(a.status == 200 && has(a.body, "\"text\":\"first, no frog\""));
            {
                Json::Value v = parse(a.body);
                CHECK(v["versions"].size() == 2 && v["versions"][0]["text"].asString() == "frist" && v["versions"][1]["text"].asString() == "first");
                CHECK(v["versions"][0]["files"].size() == 1 && v["versions"][1]["files"].size() == 1 && v["versions"][0]["files"][0].asString() == fid);
                CHECK(v["files"].size() == 1 && v["files"][0].isMember("removed") && !v.isMember("deleted"));
                CHECK(v["versions"][0]["until"].asInt64() == v["versions"][1]["ts"].asInt64() && v["versions"][1]["until"].asInt64() == v["edited"].asInt64());
            }
            CHECK(pond.call(&lee, "GET", FF + "/chunks").status == 200); /* the log's files, to those who read it */
            a = pond.call(&lee, "GET", GC + "/log");
            CHECK(a.status == 200 && has(a.body, "frist"));
            /* a channel that denies it to their roles: not there */
            CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":" + MOD + ",\"allow\":[],\"deny\":[\"view_message_log\"]}]}").status == 204);
            CHECK(channel_id(lee, "news") == news && pond.call(&lee, "GET", "/pond/v1/channels/" + std::to_string(news) + "/log").status == 404);
            CHECK(pond.call(&dan, "GET", "/pond/v1/channels/" + std::to_string(news) + "/log").status == 200); /* a rank may everywhere */

            /* deleting: one's own, or anyone's where one may manage messages; gone for every member, kept in the log */
            a = pond.call(&lee, "POST", GC + "/send", "{\"text\":\"lee was here\"}");
            const std::string L = std::to_string(num_of(a.body, "id")), GL = GC + "/messages/" + L;
            a = pond.call(&kim, "POST", GL + "/delete");
            CHECK(a.status == 409 && has(a.body, "no_permission")); /* not his, and he may not */
            CHECK(pond.call(&lee, "POST", GL + "/delete").status == 204); /* her own */
            CHECK(pond.call(&lee, "POST", GL + "/delete").status == 404); /* once */
            CHECK(pond.call(&lee, "POST", GL + "/edit", "{\"text\":\"back\"}").status == 404);
            CHECK(pond.call(&lee, "POST", GM + "/delete").status == 204); /* Kim's, as a moderator */
            a = pond.call(&kim, "GET", GC + "/messages?limit=10");
            CHECK(!has(a.body, "lee was here") && !has(a.body, "first, no frog"));
            a = pond.call(&kim, "GET", "/pond/v1/events?after=" + std::to_string(e1));
            CHECK(has(a.body, "\"kind\":\"message_deleted\",\"data\":{\"id\":" + M + ",\"channel\":" + std::to_string(gen) + "}") &&
                  !has(a.body, "lee was here") && !has(a.body, "no frog")); /* what was said of them before is taken back too */
            a = pond.call(&kim, "GET", "/pond/v1/events?after=" + std::to_string(e0));
            CHECK(!has(a.body, "\"kind\":\"message\",\"data\":{\"id\":" + M) && !has(a.body, "first"));
            CHECK(pond.call(&kim, "GET", FF + "/chunks").status == 200); /* still his own upload */
            CHECK(pond.ctl("log", &out) == 0 && has(out, "message_delete"));
            a = pond.call(&lee, "GET", GC + "/log");
            CHECK(has(a.body, "lee was here") && has(a.body, "\"deleted\":{\"ts\":") && has(a.body, "\"by\":\"" + lee.id + "\""));

            /* purging: only a deleted message, by whoever may both manage messages and view the log there */
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"still here\"}");
            const std::string K = std::to_string(num_of(a.body, "id"));
            CHECK(has(pond.call(&lee, "POST", GC + "/messages/" + K + "/purge").body, "not_deleted"));
            CHECK(pond.call(&kim, "POST", GM + "/purge").status == 404);
            CHECK(pond.ctl("message show " + M, &out) == 0 && has(out, "frist") && has(out, "frog.png") && has(out, "dropped by an edit"));
            CHECK(pond.call(&lee, "POST", GM + "/purge").status == 204);
            CHECK(pond.call(&lee, "GET", GM + "/versions").status == 404);
            CHECK(pond.call(&kim, "GET", FF + "/chunks").status == 404); /* the file went with it: nothing else carried it */
            CHECK(access((pond.dir + "/files/" + fid).c_str(), F_OK) != 0);
            CHECK(pond.ctl("message show " + M, &out) != 0);
            CHECK(pond.ctl("message purge " + K + " --yes") == 0); /* pondctl deletes it first */
            CHECK(!has(pond.call(&kim, "GET", GC + "/messages?limit=10").body, "still here"));
            CHECK(pond.ctl("log", &out) == 0 && has(out, "message_purge"));
            CHECK(pond.call(&dan, "POST", NEWS, "{\"overrides\":[{\"role\":0,\"allow\":[],\"deny\":[\"view_channels\"]},{\"role\":" + W +
                                                    ",\"allow\":[\"view_channels\"],\"deny\":[]}]}").status == 204); /* as it was */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + lee.id + "/roles", "{\"roles\":[]}").status == 204);
        }

        /* ---- replies, reactions and mentions (protocol 15, docs/design.md, "Replies, reactions and mentions") ---- */
        {
            a = pond.call(&kim, "GET", "/pond/v1/info");
            CHECK(has(a.body, "\"message_edits\",\"addresses\",\"key_chain\",\"unlock\",\"replies\",\"reactions\",\"mentions\""));
            const int64_t gen = channel_id(kim, "general");
            const std::string GC = "/pond/v1/channels/" + std::to_string(gen);
            const int64_t e0 = num_of(pond.call(&lee, "GET", "/pond/v1/info").body, "cursor");
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"the pond is cold today\"}");
            const std::string O = std::to_string(num_of(a.body, "id")), GO = GC + "/messages/" + O;
            CHECK(a.status == 200 && !has(a.body, "\"reply\"") && !has(a.body, "\"reactions\"") && !has(a.body, "\"mentions\""));

            /* a reply answers a message in the same channel that is still there */
            CHECK(pond.call(&lee, "POST", GC + "/send", "{\"text\":\"brr\",\"reply_to\":999999}").status == 400);
            CHECK(pond.call(&lee, "POST", GC + "/send", "{\"text\":\"brr\",\"reply_to\":\"" + O + "\"}").status == 400);
            a = pond.call(&dan, "POST", "/pond/v1/channels/" + std::to_string(news) + "/send", "{\"text\":\"elsewhere\"}");
            CHECK(pond.call(&dan, "POST", GC + "/send", "{\"text\":\"brr\",\"reply_to\":" + std::to_string(num_of(a.body, "id")) + "}").status == 400);
            a = pond.call(&lee, "POST", GC + "/send", "{\"text\":\"brr\",\"reply_to\":" + O + "}");
            CHECK(a.status == 200 && has(a.body, "\"reply\":{\"id\":" + O + ",\"author\":\"" + kim.id + "\",\"text\":\"the pond is cold today\"}"));
            const std::string R = std::to_string(num_of(a.body, "id"));
            CHECK(has(pond.call(&kim, "GET", GC + "/messages?limit=5").body, "\"reply\":{\"id\":" + O));
            /* a long one is quoted in part */
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"" + std::string(300, 'z') + "\"}");
            a = pond.call(&lee, "POST", GC + "/send", "{\"text\":\"long\",\"reply_to\":" + std::to_string(num_of(a.body, "id")) + "}");
            CHECK(has(a.body, "\"text\":\"" + std::string(200, 'z') + "\xE2\x80\xA6\"}"));
            /* the message replied to, edited: the reply quotes it as it reads now, in the history and in what was said before */
            CHECK(pond.call(&kim, "POST", GO + "/edit", "{\"text\":\"the pond is freezing\"}").status == 200);
            a = pond.call(&kim, "GET", GC + "/messages?limit=5");
            CHECK(has(a.body, "\"reply\":{\"id\":" + O + ",\"author\":\"" + kim.id + "\",\"text\":\"the pond is freezing\"}"));
            a = pond.call(&lee, "GET", "/pond/v1/events?after=" + std::to_string(e0));
            CHECK(!has(a.body, "cold today") && has(a.body, "\"text\":\"brr\""));

            /* reactions: an emoji, not words; for whoever may add them in the channel */
            const std::string FROG = "\xF0\x9F\x90\xB8", HEART = "\xE2\x9D\xA4\xEF\xB8\x8F";
            for (const std::string bad : {std::string("\"x\""), std::string("\"\""), "\"" + FROG + " \"", std::string("\"\xF0\x9F\""),
                                          "\"\\u0007" + FROG + "\"", "\"" + FROG + FROG + FROG + FROG + FROG + FROG + FROG + FROG + FROG + "\""})
                CHECK(pond.call(&lee, "POST", GO + "/react", "{\"emoji\":" + bad + "}").status == 400);
            CHECK(pond.call(&lee, "POST", GO + "/react", "{\"emoji\":42}").status == 400);
            a = pond.call(&lee, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}");
            CHECK(a.status == 409 && has(a.body, "no_permission")); /* everyone was set without it, above */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone",
                            "{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\",\"add_reactions\"]}").status == 204);
            const int64_t e1 = num_of(pond.call(&lee, "GET", "/pond/v1/info").body, "cursor");
            a = pond.call(&lee, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}");
            CHECK(a.status == 200 && a.body == "{\"id\":" + O + ",\"channel\":" + std::to_string(gen) + ",\"reactions\":[{\"emoji\":\"" + FROG +
                                                   "\",\"count\":1,\"members\":[\"" + lee.id + "\"]}]}");
            CHECK(pond.call(&lee, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}").body == a.body); /* once each */
            CHECK(pond.call(&kim, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}").status == 200);
            a = pond.call(&kim, "POST", GO + "/react", "{\"emoji\":\"" + HEART + "\"}");
            CHECK(has(a.body, "{\"emoji\":\"" + FROG + "\",\"count\":2,\"members\":[\"" + lee.id + "\",\"" + kim.id + "\"]},{\"emoji\":\"" + HEART + "\",\"count\":1"));
            CHECK(has(pond.call(&lee, "GET", GC + "/messages?limit=10").body, "\"reactions\":[{\"emoji\":\"" + FROG + "\",\"count\":2"));
            a = pond.call(&lee, "POST", GO + "/unreact", "{\"emoji\":\"" + FROG + "\"}");
            CHECK(a.status == 200 && has(a.body, "\"count\":1,\"members\":[\"" + kim.id + "\"]"));
            CHECK(pond.call(&lee, "POST", GO + "/unreact", "{\"emoji\":\"" + FROG + "\"}").body == a.body);
            /* the events: each change, and every one of them (and the message's own) says the reactions as they are now */
            a = pond.call(&kim, "GET", "/pond/v1/events?after=" + std::to_string(e1));
            {
                Json::Value v = parse(a.body);
                int seen = 0;
                for (const auto &e : v["events"])
                    if (e["kind"].asString() == "message_reactions") {
                        seen++;
                        CHECK(e["data"]["reactions"].size() == 2 && e["data"]["reactions"][0]["count"].asInt() == 1);
                    }
                CHECK(seen == 4);
            }
            a = pond.call(&kim, "GET", "/pond/v1/events?after=" + std::to_string(e0));
            CHECK(has(a.body, "\"text\":\"the pond is freezing\",\"ts\":") && has(a.body, "\"edited\":"));
            /* muted: none added, but one may be taken back */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + kim.id + "/mute", "{}").status == 204);
            CHECK(pond.call(&kim, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}").status == 409);
            CHECK(pond.call(&kim, "POST", GO + "/unreact", "{\"emoji\":\"" + HEART + "\"}").status == 200);
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + kim.id + "/unmute").status == 204);
            /* at most twenty different ones on a message */
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"react away\"}");
            const std::string GA = GC + "/messages/" + std::to_string(num_of(a.body, "id"));
            for (int i = 0; i < 20; i++) {
                const std::string e = std::string("\xF0\x9F\x98") + (char)(0x80 + i);
                CHECK(pond.call(i % 2 ? &kim : &dan, "POST", GA + "/react", "{\"emoji\":\"" + e + "\"}").status == 200);
                std::this_thread::sleep_for(std::chrono::milliseconds(220)); /* within the rate for sends */
            }
            a = pond.call(&lee, "POST", GA + "/react", "{\"emoji\":\"" + FROG + "\"}");
            CHECK(a.status == 409 && has(a.body, "too_many_reactions"));
            CHECK(pond.call(&lee, "POST", GA + "/react", "{\"emoji\":\"\xF0\x9F\x98\x80\"}").status == 200); /* one already there */

            /* mentions: members by id, and everyone or a role only for whoever may */
            a = pond.call(&kim, "POST", GC + "/send", "{\"text\":\"hi <@" + lee.id + "> and <@" + std::string(52, 'a') + "> @everyone <@&" + W + ">\"}");
            CHECK(a.status == 200 && has(a.body, "\"mentions\":{\"members\":[\"" + lee.id + "\"]}"));
            const std::string GK = GC + "/messages/" + std::to_string(num_of(a.body, "id"));
            a = pond.call(&dan, "POST", GC + "/send", "{\"text\":\"@everyone, <@&" + W + "> and <@&99999>: <@" + kim.id + "> <@" + kim.id + ">\"}");
            CHECK(a.status == 200 && has(a.body, "\"mentions\":{\"members\":[\"" + kim.id + "\"],\"roles\":[" + W + "],\"everyone\":true}"));
            CHECK(!has(pond.call(&dan, "POST", GC + "/send", "{\"text\":\"mail me @everyoneelse\"}").body, "\"mentions\""));
            /* an edit says them again */
            a = pond.call(&kim, "POST", GK + "/edit", "{\"text\":\"hi all\"}");
            CHECK(a.status == 200 && !has(a.body, "\"mentions\""));
            a = pond.call(&kim, "POST", GK + "/edit", "{\"text\":\"hi <@" + dan.id + ">\"}");
            CHECK(has(a.body, "\"mentions\":{\"members\":[\"" + dan.id + "\"]}"));
            CHECK(has(pond.call(&lee, "GET", GC + "/messages?limit=10").body, "\"mentions\":{\"members\":[\"" + dan.id + "\"]}"));
            /* a role may be given mention_everyone, here or by a channel */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + std::to_string(gen) + "/overrides",
                            "{\"overrides\":[{\"role\":0,\"allow\":[\"mention_everyone\"],\"deny\":[]}]}").status == 204);
            CHECK(has(pond.call(&kim, "POST", GC + "/send", "{\"text\":\"@everyone\"}").body, "\"mentions\":{\"everyone\":true}"));
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/channels/" + std::to_string(gen) + "/overrides", "{\"overrides\":[]}").status == 204);

            /* the message replied to, deleted: the reply says only that it is gone, and nothing reacts to it */
            CHECK(pond.call(&kim, "POST", GO + "/delete").status == 204);
            a = pond.call(&lee, "GET", GC + "/messages?limit=20");
            CHECK(has(a.body, "\"reply\":{\"id\":" + O + ",\"deleted\":true}") && !has(a.body, "freezing"));
            a = pond.call(&lee, "GET", "/pond/v1/events?after=" + std::to_string(e0));
            CHECK(!has(a.body, "freezing") && has(a.body, "\"text\":\"brr\""));
            CHECK(pond.call(&lee, "POST", GO + "/react", "{\"emoji\":\"" + FROG + "\"}").status == 404);
            CHECK(pond.call(&lee, "POST", GC + "/send", "{\"text\":\"late\",\"reply_to\":" + O + "}").status == 400);
            CHECK(pond.call(&dan, "POST", GO + "/purge").status == 204);
            CHECK(has(pond.call(&lee, "GET", GC + "/messages?limit=20").body, "\"reply\":{\"id\":" + O + ",\"deleted\":true}"));
            (void)R;
            std::this_thread::sleep_for(std::chrono::seconds(4)); /* Kim's rate for sends filled again, for the shop */
            CHECK(pond.call(&dan, "POST", "/pond/v1/admin/everyone",
                            "{\"permissions\":[\"view_channels\",\"send_messages\",\"attach_files\",\"connect\",\"speak\",\"video\"]}").status == 204);
        }

        /* ---- a page for some roles only ---- */
        a = pond.call(&dan, "POST", PG + "create", "{\"title\":\"Writers' room\",\"roles\":[" + W + "]}");
        CHECK(a.status == 200);
        const std::string WP = std::to_string(num_of(a.body, "id"));
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/info").body, "\"title\":\"Writers' room\""));
        CHECK(!has(pond.call(&lee, "GET", "/pond/v1/info").body, "Writers' room"));
        CHECK(pond.call(&lee, "GET", "/pond/v1/pages/" + WP).status == 404);
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/pages/" + WP).body, "\"roles\":[" + W + "]"));
        {
            int64_t c5 = num_of(pond.call(&lee, "GET", "/pond/v1/info").body, "cursor");
            CHECK(pond.call(&dan, "POST", PG + WP + "/edit", "{\"roles\":null}").status == 204);
            a = pond.call(&lee, "GET", "/pond/v1/events?after=" + std::to_string(c5));
            CHECK(has(a.body, "\"kind\":\"pages\",\"data\":{\"pages\":[") && has(a.body, "Writers' room"));
        }
        CHECK(pond.call(&lee, "GET", "/pond/v1/pages/" + WP).status == 200);
        CHECK(pond.call(&dan, "POST", PG + WP + "/delete").status == 204);

        /* ---- an events page ---- */
        a = pond.call(&dan, "POST", PG + "create", "{\"title\":\"Events\",\"kind\":\"events\"}");
        const std::string EP = std::to_string(num_of(a.body, "id"));
        const int64_t tomorrow = (int64_t)time(nullptr) * 1000 + 86400000;
        CHECK(pond.call(&fay, "POST", PG + EP + "/events/create", "{\"title\":\"x\",\"starts\":" + std::to_string(tomorrow) + "}").status == 404);
        CHECK(pond.call(&dan, "POST", PG + EP + "/events/create", "{\"title\":\"x\"}").status == 400);
        a = pond.call(&dan, "POST", PG + EP + "/events/create",
                      "{\"title\":\"Game night\",\"place\":\"#general\",\"starts\":" + std::to_string(tomorrow) + ",\"ends\":" + std::to_string(tomorrow + 7200000) + "}");
        CHECK(a.status == 200);
        const std::string EV = std::to_string(num_of(a.body, "id"));
        a = pond.call(&kim, "POST", "/pond/v1/pages/" + EP + "/events/" + EV + "/going", "{\"going\":true}");
        CHECK(a.status == 200 && has(a.body, "\"count\":1"));
        a = pond.call(&kim, "GET", "/pond/v1/pages/" + EP);
        CHECK(has(a.body, "\"title\":\"Game night\"") && has(a.body, "\"going\":1,\"me\":true"));
        CHECK(has(pond.call(&lee, "GET", "/pond/v1/pages/" + EP).body, "\"going\":1,\"me\":false"));
        CHECK(pond.call(&dan, "POST", PG + EP + "/events/" + EV + "/edit", "{\"title\":\"Games night\"}").status == 204);
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/pages/" + EP).body, "Games night"));
        CHECK(pond.call(&dan, "POST", PG + EP + "/events/" + EV + "/delete").status == 204);
        CHECK(!has(pond.call(&kim, "GET", "/pond/v1/pages/" + EP).body, "Games night"));

        /* ---- a roles page: roles members take for themselves ---- */
        const std::string PINGS = made(dan, "{\"name\":\"Pings\"}");
        a = pond.call(&dan, "POST", PG + "create",
                      "{\"title\":\"Pick roles\",\"kind\":\"roles\",\"data\":{\"roles\":[{\"role\":" + PINGS + ",\"description\":\"Be told of events\"}]}}");
        CHECK(a.status == 200);
        const std::string RP = std::to_string(num_of(a.body, "id"));
        CHECK(has(pond.call(&lee, "GET", "/pond/v1/pages/" + RP).body, "\"data\":{\"multiple\":true,\"roles\":[{\"description\":\"Be told of events\",\"role\":" + PINGS));
        a = pond.call(&lee, "POST", "/pond/v1/pages/" + RP + "/roles", "{\"roles\":[" + PINGS + "]}");
        CHECK(a.status == 200 && has(a.body, "\"roles\":[" + PINGS + "]"));
        CHECK(has(pond.call(&lee, "GET", "/pond/v1/pages/" + RP).body, "\"mine\":[" + PINGS + "]"));
        CHECK(pond.call(&lee, "POST", "/pond/v1/pages/" + RP + "/roles", "{\"roles\":[" + W + "]}").status == 409); /* not offered */
        CHECK(pond.call(&lee, "POST", "/pond/v1/pages/" + RP + "/roles", "{\"roles\":[]}").status == 200);
        CHECK(has(pond.call(&lee, "GET", "/pond/v1/pages/" + RP).body, "\"mine\":[]"));
        /* someone who may manage pages may offer only roles below their own, with no more than they may do */
        const std::string ED = made(dan, "{\"name\":\"Editors\",\"permissions\":[\"manage_pages\"]}");
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + kim.id + "/roles", "{\"roles\":[" + W + "," + ED + "]}").status == 204);
        a = pond.call(&kim, "POST", PG + "create", "{\"title\":\"x\",\"kind\":\"roles\",\"data\":{\"roles\":[{\"role\":" + W + "}]}}"); /* his highest */
        CHECK(a.status == 409 && has(a.body, "outranked"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/members/" + kim.id + "/roles", "{\"roles\":[" + W + "]}").status == 204);

        /* ---- the shop, paid through Stripe (a fake one here) ---- */
        a = pond.call(&dan, "POST", PG + "create", "{\"title\":\"Shop\",\"kind\":\"shop\",\"data\":{\"currency\":\"eur\"}}");
        CHECK(a.status == 200);
        const std::string SP = std::to_string(num_of(a.body, "id"));
        CHECK(pond.call(&dan, "POST", PG + "create", "{\"title\":\"x\",\"kind\":\"shop\",\"data\":{\"currency\":\"EURO\"}}").status == 400);
        a = pond.call(&dan, "POST", PG + SP + "/items/create", "{\"title\":\"Sticker\",\"price\":300,\"stock\":5,\"image\":\"sticker.png\"}");
        CHECK(a.status == 200);
        const std::string IT = std::to_string(num_of(a.body, "id"));
        a = pond.call(&dan, "POST", PG + SP + "/items/create", "{\"title\":\"Tip jar\",\"price\":100,\"custom\":true}");
        const std::string TIP = std::to_string(num_of(a.body, "id"));
        CHECK(pond.call(&kim, "POST", PG + SP + "/items/create", "{\"title\":\"x\",\"price\":1}").status == 404);
        a = pond.call(&kim, "GET", "/pond/v1/pages/" + SP);
        CHECK(has(a.body, "\"title\":\"Sticker\",\"description\":\"\",\"image\":\"sticker.png\",\"price\":300,\"custom\":false,\"stock\":5") &&
              has(a.body, "\"payments\":false"));
        const std::string BUY = "/pond/v1/pages/" + SP + "/items/";
        a = pond.call(&kim, "POST", BUY + IT + "/buy", "{}");
        CHECK(a.status == 409 && has(a.body, "no_payments"));
        a = pond.call(&dan, "POST", "/pond/v1/admin/shop/stripe", "{\"key\":\"sk_test_wrongwrongwrong1\"}");
        CHECK(a.status == 409 && has(a.body, "Invalid API Key"));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/shop/stripe", "{\"key\":\"not a key\"}").status == 400);
        CHECK(pond.call(&fay, "POST", "/pond/v1/admin/shop/stripe", "{\"key\":null}").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/shop/stripe", "{\"key\":\"sk_test_good_0123456789\"}").status == 204);
        a = pond.call(&kim, "GET", "/pond/v1/info");
        CHECK(has(a.body, "\"shop\":{\"payments\":true,\"test\":true}") && !has(a.body, "sk_test"));
        a = pond.call(&kim, "POST", BUY + IT + "/buy", "{\"quantity\":2}");
        CHECK(a.status == 200 && has(a.body, "\"url\":\"https://buy.stripe.com/test_1\""));
        const std::string O1 = std::to_string(num_of(a.body, "order"));
        CHECK(stripe.saw("POST /v1/prices ") && stripe.saw("currency=eur") && stripe.saw("unit_amount=300"));
        CHECK(stripe.saw("metadata%5Bpond_order%5D=" + O1) && stripe.saw("hosted_confirmation"));
        a = pond.call(&kim, "POST", BUY + TIP + "/buy", "{\"amount\":50}");
        CHECK(a.status == 409 && has(a.body, "too_little"));
        CHECK(pond.call(&kim, "POST", BUY + TIP + "/buy", "{\"amount\":500}").status == 200);
        CHECK(pond.call(&kim, "POST", BUY + IT + "/buy", "{\"quantity\":6}").status == 409); /* only 5 */
        a = pond.call(&kim, "GET", "/pond/v1/orders");
        CHECK(has(a.body, "\"title\":\"Sticker\",\"quantity\":2,\"amount\":600,\"currency\":\"eur\",\"status\":\"open\"") && has(a.body, "test_1"));
        CHECK(!has(pond.call(&lee, "GET", "/pond/v1/orders").body, "Sticker")); /* hers alone */
        CHECK(pond.call(&lee, "GET", "/pond/v1/admin/orders").status == 404);
        CHECK(has(pond.call(&dan, "GET", "/pond/v1/admin/orders").body, "\"member\":\"" + kim.id));
        {
            int64_t c6 = num_of(pond.call(&kim, "GET", "/pond/v1/info").body, "cursor");
            std::lock_guard<std::mutex> g(stripe.mu);
            stripe.paid.insert("plink_1");
            (void)c6;
        }
        CHECK(until([&] { return has(pond.call(&kim, "GET", "/pond/v1/orders").body, "\"id\":" + O1 + ",\"item\":" + IT + ",\"title\":\"Sticker\",\"quantity\":2,\"amount\":600,\"currency\":\"eur\",\"status\":\"paid\""); }, 20000));
        CHECK(has(pond.call(&kim, "GET", "/pond/v1/pages/" + SP).body, "\"stock\":3"));
        CHECK(until([&] { std::lock_guard<std::mutex> g(stripe.mu); return stripe.closed.count("plink_1") == 1; }, 5000));
        CHECK(pond.call(&dan, "POST", PG + SP + "/items/" + TIP + "/edit", "{\"active\":false}").status == 204);
        CHECK(!has(pond.call(&kim, "GET", "/pond/v1/pages/" + SP).body, "Tip jar") && has(pond.call(&dan, "GET", "/pond/v1/pages/" + SP).body, "Tip jar"));
        CHECK(pond.call(&kim, "POST", BUY + TIP + "/buy", "{\"amount\":500}").status == 404);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/shop/stripe", "{\"key\":null}").status == 204);
        CHECK(pond.ctl("log", &out) == 0 && has(out, "set_stripe") && has(out, "item_create") && !has(out, "sk_test_good"));

        /* ---- an entry form: those joining apply, and are accepted or declined ---- */
        a = pond.call(&dan, "POST", PG + "create",
                      "{\"title\":\"Apply\",\"kind\":\"form\",\"body\":\"Tell us about you.\",\"data\":{\"required_to_join\":true,\"questions\":["
                      "{\"id\":\"why\",\"label\":\"Why join?\",\"kind\":\"long\",\"required\":true},"
                      "{\"id\":\"from\",\"label\":\"Where from?\",\"kind\":\"choice\",\"choices\":[\"A friend\",\"The web\"]}]}}");
        CHECK(a.status == 200);
        const std::string FP = std::to_string(num_of(a.body, "id"));
        Identity moe;
        const std::string mi = invite(pond, "--uses 5");
        a = pond.call(&moe, "POST", "/pond/v1/join", join_body(moe, mi, "Moe"), "*");
        CHECK(a.status == 409 && has(a.body, "application_required") && has(a.body, "\"intro\":\"Tell us about you.\"") && has(a.body, "Why join?"));
        CHECK(pond.call(&moe, "POST", "/pond/v1/join", join_body(moe, std::string(26, 'a'), "Moe"), "*").status == 404); /* a bad invite says nothing */
        auto apply = [&](const std::string &answers) {
            return pond.call(&moe, "POST", "/pond/v1/apply",
                             "{\"invite\":" + jstr(mi) + ",\"chain\":" + jstr(moe.chain) + ",\"profile\":{\"display_name\":\"Moe\"},\"answers\":" + answers + "}", "*");
        };
        CHECK(apply("{\"from\":\"A friend\"}").status == 400);                     /* why is needed */
        CHECK(apply("{\"why\":\"fun\",\"from\":\"Somewhere\"}").status == 400);     /* no such choice */
        CHECK(apply("{\"why\":\"For the frogs\",\"from\":\"A friend\"}").status == 200);
        CHECK(apply("{\"why\":\"again\"}").status == 409);
        a = pond.call(&moe, "POST", "/pond/v1/join", join_body(moe, mi, "Moe"), "*");
        CHECK(a.status == 409 && has(a.body, "application_pending"));
        CHECK(pond.call(&kim, "GET", "/pond/v1/admin/applications").status == 404);
        a = pond.call(&dan, "GET", "/pond/v1/admin/applications");
        CHECK(has(a.body, "\"member\":\"" + moe.id + "\"") && has(a.body, "\"answer\":\"For the frogs\"") && has(a.body, "\"status\":\"pending\""));
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/applications/" + moe.id + "/decline", "{\"reason\":\"Tell us more\"}").status == 204);
        a = pond.call(&moe, "POST", "/pond/v1/join", join_body(moe, mi, "Moe"), "*");
        CHECK(a.status == 409 && has(a.body, "application_declined") && has(a.body, "Tell us more"));
        CHECK(apply("{\"why\":\"For the frogs, and the ponds\"}").status == 200);
        CHECK(pond.call(&dan, "POST", "/pond/v1/admin/applications/" + moe.id + "/accept", "{}").status == 204);
        CHECK(pond.call(&moe, "GET", "/pond/v1/info").status == 200); /* a member now */
        CHECK(pond.call(&moe, "POST", "/pond/v1/join", join_body(moe, mi, "Moe"), "*").status == 200);
        CHECK(pond.ctl("log", &out) == 0 && has(out, "application_decline") && has(out, "application_accept"));
        CHECK(pond.call(&dan, "POST", PG + FP + "/delete").status == 204);
        CHECK(pond.call(&dan, "POST", PG + EP + "/delete").status == 204);
        CHECK(pond.call(&dan, "POST", PG + RP + "/delete").status == 204);
        CHECK(pond.call(&dan, "POST", PG + SP + "/delete").status == 204);
    }

    /* ---- its addresses (ezp2p/pond#56): said once there are some, with a larger seq only when they change ---- */
    {
        a = pond.call(&ann, "GET", "/pond/v1/info");
        CHECK(has(a.body, "\"message_edits\",\"addresses\"") && !has(a.body, "\"addresses\":{")); /* the feature, but none named yet */
        auto again = [&](const std::string &address) {
            pond.down();
            pond.write_conf("127.0.0.1", address);
            CHECK(pond.up());
        };
        auto said = [&] {
            const std::string b = pond.call(&ann, "GET", "/pond/v1/info").body;
            const size_t i = b.find("\"addresses\":{");
            return i == std::string::npos ? std::string() : b.substr(i + 12, b.find('}', i) - i - 11);
        };
        const int64_t before = num_of(a.body, "cursor");
        again("new.example.org");
        CHECK(until([&] { return has(said(), "[\"new.example.org\"]"); }));
        const std::string one = said();
        a = pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(before));
        CHECK(has(a.body, "\"kind\":\"pond\"") && has(a.body, "new.example.org"));
        again("[new.example.org]"); /* the same */
        CHECK(pond.call(&ann, "GET", "/pond/v1/info").status == 200);
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        CHECK(said() == one);
        again("[newer.example.org, new.example.org]");
        CHECK(until([&] { return has(said(), "[\"newer.example.org\",\"new.example.org\"]"); }));
        CHECK(num_of(said(), "seq") > num_of(one, "seq"));
        std::string inv;
        CHECK(pond.ctl("invite create 2>/dev/null", &inv) == 0 && has(inv, "pond://newer.example.org?"));
        CHECK(pond.ctl("info", &inv) == 0 && has(inv, "also at      new.example.org"));
    }

    /* ---- replacing its key (ezp2p/pond#58): the same Pond; whoever missed it is told how, and only a member is ---- */
    {
        a = pond.call(&ann, "GET", "/pond/v1/info");
        CHECK(has(a.body, "\"key_chain\"") && !has(a.body, "\"keys\":"));
        const int64_t before = num_of(a.body, "cursor");
        CHECK(pond.ctl("key", &out) == 0 && has(out, "a stolen key can't be replaced"));
        CHECK(pond.ctl("key replace </dev/null 2>&1", &out) != 0 && has(out, "no backup key"));
        CHECK(pond.ctl("key backup </dev/null 2>&1", &out) != 0 && has(out, "nothing was changed"));
        auto typed = [&](const std::string &text, const std::string &cmd) {
            std::ofstream(pond.db.dir + "/typed") << text;
            return pond.ctl(cmd + " < " + pond.db.dir + "/typed", &out);
        };
        auto backup_of = [](const std::string &o) {
            std::string b;
            size_t at = o.find("shown only now:\n\n"), end = o.find("\n\nWrite", at);
            for (char c : o.substr(at + 17, end - at - 17))
                b += c == ' ' ? std::string() : std::string(1, c);
            return b;
        };
        CHECK(typed("yes\n", "key backup") == 0);
        const std::string backup = backup_of(out);
        CHECK(backup.size() == 52);
        pond.down();
        CHECK(pond.up() && until([&] { return has(pond.call(&ann, "GET", "/pond/v1/events?after=" + std::to_string(before)).body, "pond.inception"); }));
        CHECK(has(pond.call(&ann, "GET", "/pond/v1/info").body, "\"keys\":\""));
        unsigned char was[32];
        memcpy(was, pond.seal_pub, 32);
        CHECK(typed(std::string(52, 'a') + "\nyes\n", "key replace") != 0 && has(out, "not this Pond's backup key"));
        CHECK(typed(backup + "\nyes\n", "key replace") == 0 && backup_of(out).size() == 52 && backup_of(out) != backup);
        pond.down();
        CHECK(pond.up());
        a = pond.call(&ann, "GET", "/pond/v1/info"); /* sealed to the old key */
        CHECK(a.status == 421 && has(a.body, "key_changed") && has(a.body, "pond.rotate"));
        a = pond.call(&ann, "POST", "/pond/v1/profile", "{}");
        CHECK(a.status == 421);
        Identity nobody;
        a = pond.call(&nobody, "GET", "/pond/v1/info");
        CHECK(a.status == 404 && !has(a.body, "keys"));
        CHECK(pond.call(&nobody, "POST", "/pond/v1/join", join_body(nobody, "x", "N"), "*").status == 404);
        /* the new key: what the Pond says now, and the same id */
        CHECK(pond.ctl("info", &out) == 0 && has(out, P));
        size_t sk = out.find("seal key");
        CHECK(unhex(out.substr(out.find_first_not_of(' ', sk + 8), 64), pond.seal_pub, 32) && memcmp(was, pond.seal_pub, 32) != 0);
        a = pond.call(&ann, "GET", "/pond/v1/info");
        CHECK(a.status == 200 && has(a.body, "\"id\":\"" + P + "\"") && has(a.body, "pond.rotate"));
        CHECK(unhex(parse(a.body)["pond"]["key"].asString(), pond_pub, 32) && receipt(a, P) == Receipt::OK);
        std::string inv;
        CHECK(pond.ctl("invite create 2>/dev/null", &inv) == 0 && has(inv, "&k=" + base32(pond.seal_pub, 32)));
    }

    /* ---- what nobody may ask ---- */
    CHECK(pond.call(&ann, "GET", "/pond/v1/nothing").status == 404);
    CHECK(pond.call(&ann, "POST", "/pond/v1/info").status == 404);
    CHECK(pond.call(&ann, "DELETE", "/pond/v1/info").status == 404); /* not 405 */
    CHECK(pond.call(&ann, "GET", "/pond/v1/channels/01/messages").status == 404);
    CHECK(pond.call(&ann, "GET", "/").status == 404);
    CHECK(pond.call(&ann, "GET", "/pond/v1/info", "", std::string(52, 'a')).status == 404); /* signed for another Pond */
    a = pond.call(&ann, "GET", "/pond/v1/info", "", "", -10 * 60 * 1000);
    CHECK(a.status == 401 && has(a.body, "clock_skew") && receipt(a, P) == Receipt::OK); /* a member may be told their clock is off */
    {   /* the very same sealed request twice: the second is a replay */
        unsigned char raw[16], enc[32], key[32];
        random_bytes(raw, sizeof raw);
        std::string nonce = base64(raw, sizeof raw), opened;
        Hpke ctx;
        CHECK(hpke_sender(pond.seal_pub, seal_info(ann.id, P, nonce), enc, ctx) && answer_key(ctx, key));
        std::vector<std::string> h = {"X-Puddle-Signature: " + ann.signature("GET", "/pond/v1/info", "", P, 0, nonce),
                                      "X-Puddle-Seal: v1 kid=" + sha256_hex(std::string_view((const char *)pond.seal_pub, 32)) + "; enc=" + base64(enc, 32)};
        CHECK(https(pond.port, "GET", "/pond/v1/info", "", h).status == 200);
        a = https(pond.port, "GET", "/pond/v1/info", "", h);
        CHECK(a.status == 401 && open_answer(key, 401, a.raw, opened) && has(opened, "replayed"));
    }

    /* ---- stopping answers everyone waiting ---- */
    std::thread held([&] { woke = pond.call(&ann, "GET", "/pond/v1/events?after=999999"); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    t0 = std::chrono::steady_clock::now();
    pond.down();
    held.join();
    waited = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(woke.status == 200 && has(woke.body, "\"events\":[]") && waited < 2000);

    return finish("pond_test");
}
