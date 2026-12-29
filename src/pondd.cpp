/* pondd: the Pond service. Serves api/pond.yaml over HTTPS on one port until it is asked to stop (Ctrl-C or SIGTERM).
 * Usage: pondd [-c pond.yaml] */

#include "config.h"
#include "crash.h"
#include "db.h"
#include "key.h"
#include "locked.h"
#include "pond.h"
#include "routes.h"
#include "shared.h"
#include "tls.h"
#include "voice.h"
#include "voiceserver.h"

#include <drogon/drogon.h>

#include <drogon/orm/Exception.h>

#include <atomic>
#include <cstdio>
#include <memory>
#include <unistd.h>
#include <cstring>

using namespace pond;
using namespace drogon;

int main(int argc, char **argv)
{
    std::string path = "pond.yaml";
    bool voice_link = false;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc) {
            path = argv[++i];
        } else if (!strcmp(argv[i], "--voice-link")) {
            voice_link = true;
        } else {
            fprintf(stderr, "usage: pondd [-c pond.yaml] [--voice-link]\n");
            return 2;
        }
    }
    /* each line as it is logged, also when stdout is a file or a pipe (a service manager's journal) */
    trantor::Logger::setOutputFunction([](const char *msg, uint64_t len) { fwrite(msg, 1, len, stdout); }, [] { fflush(stdout); });
    setvbuf(stdout, nullptr, _IOLBF, 0);
    crash_report_install();
    Config cfg;
    std::string err;
    PondKey key;
    Unlock unlock; /* pond.key wrapped (key.h): its secret, or a passphrase typed at the terminal */
    if (!load_config(path, cfg, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    if (voice_link) { /* what `pondctl voice add` on the Pond takes */
        const std::string secret = cfg.voice_only ? voice_secret(cfg.data_dir) : "";
        if (secret.empty() || cfg.addresses.empty()) {
            fprintf(stderr, "pondd: --voice-link is for a voice server: set voice_only, address and data_dir\n");
            return 1;
        }
        std::string address = cfg.addresses.front();
        if (address.find(':') == std::string::npos || (address.front() == '[' && address.back() == ']'))
            address += ":" + std::to_string(cfg.chat_port);
        printf("voice://%s?secret=%s\n", address.c_str(), secret.c_str());
        return 0;
    }
    if (cfg.voice_only)
        return run_voice_server(cfg);
    if (!unlock_from_env(cfg.unlock_secret_file, key_wrapped(cfg.data_dir) && isatty(0), unlock, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    /* wrapped, and nothing given to open it: wait for someone who can (locked.h). What was given and doesn't open it is a mistake. */
    const bool wait = key_wrapped(cfg.data_dir) && unlock.secret.empty() && unlock.passphrase.empty();
    if ((!wait && !load_key(cfg.data_dir, key, err, unlock)) || !ensure_certificate(cfg.data_dir, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    /* with `redis`, this is one of several pondds (docs/scaling.md): don't begin without it */
    std::string redis_ip;
    if (!cfg.redis.host.empty() && !check_redis(cfg.redis, 30, redis_ip, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    DbPtr db = connect_db(cfg.db);
    if (!migrate(db, cfg.db, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    /* TLS only carries what members and the Pond say to each other, sealed (spec/09): any certificate will do, the Pond's own
     * or a reverse proxy's in front of it, and nothing depends on which. */
    std::string cert = cfg.data_dir + "/cert.pem";

    /* The Pond itself, once its key is open */
    std::unique_ptr<Service> svc;
    std::unique_ptr<Voice> voice;
    std::unique_ptr<Routes> made;
    std::atomic<Routes *> routes{nullptr}; /* null while locked */
    bool stopping = false;                 /* main loop only */
    auto begin = [&](PondKey k) {
        if (stopping)
            return;
        std::string why;
        if (!ensure_unlock_key(cfg.data_dir, k, why))
            LOG_ERROR << "pond.key has no unlock key: " << why;
        svc = std::make_unique<Service>(db, std::move(k), cfg.data_dir, app().getLoop());
        if (!redis_ip.empty())
            svc->share(redis_shared(cfg.redis, redis_ip, svc->key().id));
        svc->wait_ms = cfg.events_wait_ms;
        svc->link_address = link_address(cfg); /* what the invites made from the app say */
        svc->shop_settings.stripe_api = cfg.stripe_api;
        /* voice channels (docs/voice.md): one UDP port, ports.voice */
        if (cfg.voice.on) {
            VoiceSettings vs;
            vs.port = cfg.voice_port;
            /* one address is bound alone; with several, every interface */
            vs.bind = cfg.listen.size() > 1 || cfg.listen[0] == "0.0.0.0" || cfg.listen[0] == "::" ? "" : cfg.listen[0];
            vs.max_in_channel = cfg.voice.max_in_channel;
            vs.location = cfg.voice.location;
            vs.own = cfg.voice.own;
            voice = std::make_unique<Voice>(*svc, vs, app().getLoop());
            svc->voice_on = vs.own && Voice::built(); /* or once it is seen to have voice servers */
            svc->voice_servers_now = [v = voice.get()] { return v->servers_json(); };
            svc->voice_now = [v = voice.get()](const std::set<int64_t> &hidden) { return v->now_json(hidden); };
        }
        made = std::make_unique<Routes>(*svc, voice.get());
        svc->watch();
        async_run([&svc, &cfg, &db]() -> Task<> { /* members hear of a new address (ezp2p/pond#56) */
            const Outcome o = co_await svc->announce_addresses(cfg.addresses);
            if (!o.empty())
                LOG_ERROR << "the Pond's addresses could not be announced: " << o;
            const Outcome k = co_await svc->announce_keys(); /* and of its keys (ezp2p/pond#58) */
            if (!k.empty())
                LOG_ERROR << "the Pond's keys could not be announced: " << k;
            try { /* who is no longer an operator can't unlock it any more (ezp2p/pond#60) */
                for (const auto &[member, given] : unlockers(cfg.data_dir)) {
                    std::string why;
                    auto r = co_await db->execSqlCoro("SELECT 1 FROM members WHERE id = ? AND role = 'operator' AND left_ms IS NULL", member);
                    if (r.empty() && !allow_unlock(cfg.data_dir, member, false, why))
                        LOG_ERROR << member << "'s Puddle could not be taken out of pond.key: " << why;
                }
            } catch (const drogon::orm::DrogonDbException &e) {
                LOG_ERROR << "database: " << e.base().what();
            }
        });
        if (voice) {
            voice->start();
            if (!cfg.voice.own)
                LOG_INFO << "voice is carried by voice servers only (`pondctl voice add`)";
            else if (!redis_ip.empty())
                LOG_WARN << "voice.own with redis: the Pond's own voice lives in one pondd, so run only one";
            if (cfg.voice.own && Voice::built())
                LOG_INFO << "voice port: " << cfg.voice_port << " (UDP, voice and video)";
        }
        routes = made.get();
        LOG_INFO << "Pond " << svc->key().id << " is open";
    };
    std::unique_ptr<Locked> locked;
    if (wait) {
        locked = std::make_unique<Locked>(cfg.data_dir, db, [&begin](PondKey k) {
            app().getLoop()->queueInLoop([&begin, k = std::move(k)]() mutable { begin(std::move(k)); });
        });
        if (!locked->start(err)) {
            fprintf(stderr, "pondd: pond.key is wrapped and nothing was given to open it. %s\n", err.c_str());
            return 1;
        }
    }
    /* every request goes to the routes, whatever its path and method, so that nothing is answered differently from an
     * unknown path (no 405s) */
    app().registerHandlerViaRegex(
        "/.*",
        [&routes, &locked](HttpRequestPtr req) -> Task<HttpResponsePtr> {
            if (Routes *r = routes.load()) /* if, not ?: (docs/design.md, "Coroutines") */
                co_return co_await r->handle(std::move(req));
            if (locked)
                co_return co_await locked->handle(std::move(req));
            co_return Routes::not_found(); /* not begun yet */
        },
        {Get, Post, Put, Delete, Patch, Options, Head});
    app().setCustom404Page(Routes::not_found(), false);

    auto stop = [&] {
        LOG_INFO << "stopping";
        stopping = true;
        if (voice)
            voice->stop(); /* every voice connection closed */
        if (svc)
            svc->stop(); /* answers everyone waiting for events, then gives the answers a moment to go out */
        app().getLoop()->runAfter(0.3, [] { app().quit(); });
    };
    for (const std::string &l : cfg.listen)
        app().addListener(l, (uint16_t)cfg.chat_port, true, cert, cfg.data_dir + "/key.pem");
    app()
        .setLogLevel(trantor::Logger::kInfo)
        .setThreadNum(cfg.threads)
        .enableServerHeader(false)
        .setClientMaxBodySize(2 << 20) /* a chunk of a file and its headers; the routes refuse more than each takes, with a 404 */
        .setClientMaxMemoryBodySize(2 << 20)
        .setIdleConnectionTimeout(120)
        .setTermSignalHandler(stop)
        .setIntSignalHandler(stop);
    app().getLoop()->queueInLoop([&] {
        if (!locked)
            begin(std::move(key));
        for (const std::string &n : cfg.notes)
            LOG_WARN << n;
        std::string on;
        for (const std::string &l : cfg.listen)
            on += (on.empty() ? "" : ", ") + l;
        LOG_INFO << "Pond " << (locked ? locked->id() : svc->key().id) << " listening on " << on << ", chat port: " << cfg.chat_port << " (TCP)";
        if (locked)
            LOG_WARN << "pond.key is locked: waiting for `pondctl unlock`, or for an operator's Puddle";
    });
    app().run();
    return 0;
}
