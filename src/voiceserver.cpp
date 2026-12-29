#include "voiceserver.h"

#include "config.h"
#include "json.h"
#include "tls.h"
#include "voice.h"

#include <drogon/drogon.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#ifdef POND_HAVE_VOICE
#include <puddle_sfu.hpp>
#endif

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <unistd.h>

#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace pond {

namespace voicewire {

static bool key_of(std::string_view secret, unsigned char key[32])
{
    static const char info[] = "puddle-voice-server-v1";
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    size_t n = 32;
    const bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()) == 1 &&
                    EVP_PKEY_CTX_set1_hkdf_key(c, (const unsigned char *)secret.data(), (int)secret.size()) == 1 &&
                    EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *)info, (int)sizeof info - 1) == 1 &&
                    EVP_PKEY_derive(c, key, &n) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* ChaCha20-Poly1305: nonce (12), ciphertext, tag (16) */
std::string seal(std::string_view secret, std::string_view aad, std::string_view text)
{
    unsigned char key[32];
    std::string out(12 + text.size() + 16, '\0');
    unsigned char *p = (unsigned char *)out.data();
    if (!key_of(secret, key) || RAND_bytes(p, 12) != 1)
        return "";
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, m = 0;
    const bool ok = c && EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), nullptr, key, p) == 1 &&
                    EVP_EncryptUpdate(c, nullptr, &n, (const unsigned char *)aad.data(), (int)aad.size()) == 1 &&
                    EVP_EncryptUpdate(c, p + 12, &n, (const unsigned char *)text.data(), (int)text.size()) == 1 &&
                    EVP_EncryptFinal_ex(c, p + 12 + n, &m) == 1 &&
                    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, p + 12 + text.size()) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? out : "";
}

std::optional<std::string> open(std::string_view secret, std::string_view aad, std::string_view sealed, Nonce *nonce)
{
    unsigned char key[32];
    if (sealed.size() < 28 || !key_of(secret, key))
        return std::nullopt;
    const unsigned char *p = (const unsigned char *)sealed.data();
    const size_t len = sealed.size() - 28;
    std::string out(len, '\0');
    unsigned char tag[16];
    memcpy(tag, p + 12 + len, 16);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, m = 0;
    const bool ok = c && EVP_DecryptInit_ex(c, EVP_chacha20_poly1305(), nullptr, key, p) == 1 &&
                    EVP_DecryptUpdate(c, nullptr, &n, (const unsigned char *)aad.data(), (int)aad.size()) == 1 &&
                    EVP_DecryptUpdate(c, (unsigned char *)out.data(), &n, p + 12, (int)len) == 1 &&
                    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
                    EVP_DecryptFinal_ex(c, (unsigned char *)out.data() + n, &m) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok)
        return std::nullopt;
    if (nonce)
        memcpy(nonce->data(), p, 12);
    return out;
}

std::string request_aad()
{
    return "request";
}

std::string answer_aad(const Nonce &request)
{
    return "answer " + std::string((const char *)request.data(), request.size());
}

bool parse_link(const std::string &link, std::string &address, std::string &secret)
{
    static const std::string scheme = "voice://", mark = "?secret=";
    const size_t at = link.find(mark);
    if (link.rfind(scheme, 0) != 0 || at == std::string::npos)
        return false;
    address = link.substr(scheme.size(), at - scheme.size());
    secret = link.substr(at + mark.size());
    return !address.empty() && address.find_first_of(" /\t'\"\\@#") == std::string::npos && secret.size() == 64 &&
           secret.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool location_ok(std::string_view l)
{
    auto letter = [](char c) { return c >= 'A' && c <= 'Z'; };
    if (l.empty())
        return true;
    if (l.size() < 2 || !letter(l[0]) || !letter(l[1]))
        return false;
    if (l.size() == 2)
        return true;
    if (l.size() < 4 || l.size() > 6 || l[2] != '-')
        return false;
    for (char c : l.substr(3))
        if (!letter(c) && !(c >= '0' && c <= '9'))
            return false;
    return true;
}

bool matches(std::string_view choice, std::string_view id, std::string_view location)
{
    if (choice.empty() || choice == id)
        return true;
    if (choice.size() == 2)
        return location.substr(0, 2) == choice;
    return location == choice;
}

} // namespace voicewire

std::string voice_secret(const std::string &dir)
{
    const std::string path = dir + "/voice.secret";
    for (int tries = 0; tries < 2; tries++) {
        std::string s(65, '\0');
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd >= 0) {
            const ssize_t n = read(fd, s.data(), 64);
            close(fd);
            s.resize(n == 64 ? 64 : 0);
            return s;
        }
        unsigned char raw[32];
        if (RAND_bytes(raw, sizeof raw) != 1)
            return "";
        static const char hex[] = "0123456789abcdef";
        s.clear();
        for (unsigned char b : raw)
            s += hex[b >> 4], s += hex[b & 15];
        fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0)
            continue; /* someone else made it: read theirs */
        const bool ok = write(fd, s.data(), s.size()) == (ssize_t)s.size();
        close(fd);
        if (!ok) {
            unlink(path.c_str());
            return "";
        }
        return s;
    }
    return "";
}

#ifndef POND_HAVE_VOICE

int run_voice_server(const Config &)
{
    fprintf(stderr, "pondd: voice_only, but this pondd was built without voice\n");
    return 1;
}

#else

namespace {

/* our public address as an IP address, so that members can be told where to send; "" if it can't be found */
std::string ip_of(const std::string &host)
{
    addrinfo hint{}, *got = nullptr;
    hint.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host.c_str(), nullptr, &hint, &got) != 0 || !got)
        return "";
    char out[INET6_ADDRSTRLEN] = "";
    if (got->ai_family == AF_INET)
        inet_ntop(AF_INET, &((sockaddr_in *)got->ai_addr)->sin_addr, out, sizeof out);
    else if (got->ai_family == AF_INET6)
        inet_ntop(AF_INET6, &((sockaddr_in6 *)got->ai_addr)->sin6_addr, out, sizeof out);
    freeaddrinfo(got);
    return out;
}

/* The answer's SDP with a candidate at our public address too, in its first media section (they are all bundled): a server
 * behind NAT only knows its own inside addresses */
std::string with_candidate(std::string sdp, const std::string &ip, unsigned port)
{
    const size_t first = sdp.find("\nm=");
    if (ip.empty() || first == std::string::npos)
        return sdp;
    size_t at = sdp.find("a=end-of-candidates", first);
    const size_t next = sdp.find("\nm=", first + 1);
    if (at == std::string::npos || (next != std::string::npos && at > next))
        at = next == std::string::npos ? sdp.size() : next + 1;
    sdp.insert(at, "a=candidate:pub 1 UDP 2122317823 " + ip + " " + std::to_string(port) + " typ host\r\n");
    return sdp;
}

int64_t now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

struct Server {
    const Config &cfg;
    std::string secret, public_ip;
    std::unique_ptr<puddle_sfu::Sfu> sfu;
    std::mutex mu;
    std::set<std::string> silenced;              /* muted by a moderator or an admin, as the Pond last said */
    std::map<voicewire::Nonce, int64_t> seen;    /* requests answered lately: none is answered twice */
    int64_t heard = 0;                           /* when the Pond last asked */

    static constexpr int64_t SKEW = 5 * 60 * 1000; /* how far apart the two clocks may be */

    explicit Server(const Config &c) : cfg(c) {}

    std::string who()
    {
        std::string here;
        for (const puddle_sfu::Presence &p : sfu->who())
            here += (here.empty() ? "" : ",") + ("{\"channel\":" + p.room + ",\"member\":" + jstr(p.member) +
                                                  ",\"slot\":" + std::to_string(p.slot) + ",\"muted\":" + (p.muted ? "true" : "false") +
                                                  ",\"deafened\":" + (p.deafened ? "true" : "false") +
                                                  ",\"camera\":" + (p.camera ? "true" : "false") +
                                                  ",\"screen\":" + (p.screen ? "true" : "false") +
                                                  ",\"server_muted\":" + (p.server_muted ? "true" : "false") +
                                                  ",\"speak\":" + (p.rights.speak ? "true" : "false") +
                                                  ",\"video\":" + (p.rights.video ? "true" : "false") + "}");
        return "{\"location\":" + jstr(cfg.voice.location) + ",\"here\":[" + here + "]}";
    }

    /* one request of the Pond's, already opened; "" for what we don't know */
    std::string answer(const Json::Value &q)
    {
        std::string op, member, session;
        if (!get_string(q, "op", op))
            return "";
        get_string(q, "member", member);
        get_string(q, "session", session);
        const std::string room = q["channel"].isInt64() ? std::to_string(q["channel"].asInt64()) : "";
        const puddle_sfu::Rights rights{q["speak"].asBool(), q["video"].asBool()};
        auto flag = [&](const char *name) -> std::optional<bool> {
            return q.isMember(name) && q[name].isBool() ? std::optional<bool>(q[name].asBool()) : std::nullopt;
        };
        auto done = [](bool ok) { return std::string(ok ? "{\"ok\":true}" : "{\"ok\":false}"); };
        if (op == "who") {
            std::lock_guard<std::mutex> g(mu);
            silenced.clear();
            for (const Json::Value &m : q["silenced"])
                silenced.insert(m.asString());
        } else if (op == "join") {
            std::string sdp, ip;
            get_string(q, "sdp", sdp);
            get_string(q, "ip", ip);
            puddle_sfu::Joined j = sfu->join(room, member, sdp, q["udp"].asInt(), ip, rights);
            if (j.status != 200)
                return "{\"status\":" + std::to_string(j.status) + ",\"error\":" + jstr(j.error) + "}";
            return "{\"status\":200,\"session\":" + jstr(j.session) + ",\"sdp\":" + jstr(with_candidate(j.sdp, public_ip, j.udp)) +
                   ",\"udp\":" + std::to_string(j.udp) + ",\"slot\":" + std::to_string(j.slot) + "}";
        } else if (op == "state") {
            return done(sfu->state(member, session, flag("muted"), flag("deafened"), flag("camera"), flag("screen")));
        } else if (op == "watch") {
            std::map<int, std::string> tracks;
            for (const auto &key : q["tracks"].getMemberNames())
                if (key.size() > 1)
                    tracks[atoi(key.c_str() + 1)] = q["tracks"][key].asString();
            return done(sfu->watch(member, session, tracks));
        } else if (op == "leave") {
            return done(sfu->leave(member, session));
        } else if (op == "allow") {
            sfu->allow(member, room, rights);
            return done(true);
        } else if (op == "remove") {
            sfu->remove(member, room, "the Pond says they may no longer be there");
            return done(true);
        } else if (op == "mute") {
            return done(sfu->mute(member, q["muted"].asBool()));
        } else if (op == "disconnect") {
            return done(sfu->disconnect(member, ""));
        } else {
            return "";
        }
        return who();
    }

    /* The body of the response, or "" when we don't answer: not the Pond's, or too old, or said before */
    std::string handle(const std::string &body)
    {
        voicewire::Nonce nonce;
        const std::optional<std::string> text = voicewire::open(secret, voicewire::request_aad(), body, &nonce);
        Json::Value q;
        if (!text || !parse_object(*text, q) || !q["ts"].isInt64())
            return "";
        const int64_t now = now_ms(), ts = q["ts"].asInt64();
        if (ts < now - SKEW || ts > now + SKEW)
            return "";
        {
            std::lock_guard<std::mutex> g(mu);
            for (auto it = seen.begin(); it != seen.end();)
                it = it->second < now - SKEW ? seen.erase(it) : std::next(it);
            if (!seen.emplace(nonce, ts).second)
                return "";
            heard = now;
        }
        const std::string a = answer(q);
        return a.empty() ? "" : voicewire::seal(secret, voicewire::answer_aad(nonce), a);
    }

    /* A Pond that has stopped asking can't moderate, remove anyone or say who is there: let everyone go */
    void drop_if_alone()
    {
        {
            std::lock_guard<std::mutex> g(mu);
            if (now_ms() - heard < 60000)
                return;
        }
        for (auto &[member, room] : sfu->present())
            sfu->remove(member, room, "the Pond has not been heard from");
    }
};

} // namespace

int run_voice_server(const Config &cfg)
{
    using namespace drogon;
    std::string err;
    if (!ensure_certificate(cfg.data_dir, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    auto srv = std::make_unique<Server>(cfg);
    srv->secret = voice_secret(cfg.data_dir);
    if (srv->secret.empty()) {
        fprintf(stderr, "pondd: cannot read or make %s/voice.secret\n", cfg.data_dir.c_str());
        return 1;
    }
    if (!cfg.addresses.empty()) {
        std::string host = cfg.addresses.front();
        if (!host.empty() && host.front() == '[')
            host = host.substr(1, host.find(']') - 1);
        else if (const size_t colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon)
            host.resize(colon);
        srv->public_ip = ip_of(host);
        if (srv->public_ip.empty())
            LOG_WARN << "`address` " << host << " doesn't resolve: members are only told this machine's own addresses";
    }
    puddle_sfu::Settings s;
    s.port = cfg.voice_port;
    s.bind = cfg.listen.size() > 1 || cfg.listen[0] == "0.0.0.0" || cfg.listen[0] == "::" ? "" : cfg.listen[0];
    s.max_in_room = cfg.voice.max_in_channel;
    puddle_sfu::Host host;
    host.log = [](const std::string &line) { LOG_INFO << "voice: " << line; };
    host.silenced = [p = srv.get()](const std::string &member) {
        std::lock_guard<std::mutex> g(p->mu);
        return p->silenced.count(member) != 0;
    };
    srv->sfu = std::make_unique<puddle_sfu::Sfu>(std::move(s), std::move(host));
    srv->sfu->start();

    app().registerHandlerViaRegex(
        "/.*",
        [p = srv.get()](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&respond) {
            auto nothing = [] {
                auto r = HttpResponse::newHttpResponse();
                r->setStatusCode(k404NotFound);
                return r;
            };
            if (req->method() != Post || req->path() != voicewire::PATH) {
                respond(nothing());
                return;
            }
            /* setting up a connection waits on libdatachannel's threads, which a loop thread must not */
            std::thread([p, body = std::string(req->body()), respond = std::move(respond), nothing] {
                const std::string out = p->handle(body);
                if (out.empty()) {
                    respond(nothing());
                    return;
                }
                auto r = HttpResponse::newHttpResponse();
                r->setContentTypeCode(CT_APPLICATION_OCTET_STREAM);
                r->setBody(out);
                respond(r);
            }).detach();
        },
        {Get, Post, Put, Delete, Patch, Options, Head});
    auto stop = [p = srv.get()] {
        LOG_INFO << "stopping";
        p->sfu->stop();
        app().getLoop()->runAfter(0.3, [] { app().quit(); });
    };
    for (const std::string &l : cfg.listen)
        app().addListener(l, (uint16_t)cfg.chat_port, true, cfg.data_dir + "/cert.pem", cfg.data_dir + "/key.pem");
    app()
        .setLogLevel(trantor::Logger::kInfo)
        .setThreadNum(cfg.threads)
        .enableServerHeader(false)
        .setClientMaxBodySize(1 << 20)
        .setTermSignalHandler(stop)
        .setIntSignalHandler(stop);
    app().getLoop()->queueInLoop([&] {
        app().getLoop()->runEvery(5.0, [p = srv.get()] { p->drop_if_alone(); });
        LOG_INFO << "voice server listening, port " << cfg.chat_port << " (TCP, for the Pond) and " << cfg.voice_port
                 << " (UDP, voice and video). `pondd -c <pond.yaml> --voice-link` prints the link to give the Pond.";
    });
    app().run();
    return 0;
}

#endif

} // namespace pond
