/* pondd: the Pond service. Serves api/pond.yaml over HTTPS on one port until it is asked to stop (Ctrl-C or SIGTERM).
 * Usage: pondd [-c pond.yaml] */

#include "config.h"
#include "crash.h"
#include "db.h"
#include "key.h"
#include "pond.h"
#include "routes.h"
#include "tls.h"
#include "voice.h"

#include <drogon/drogon.h>

#include <cstdio>
#include <unistd.h>
#include <cstring>

using namespace pond;
using namespace drogon;

int main(int argc, char **argv)
{
    std::string path = "pond.yaml";
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc) {
            path = argv[++i];
        } else {
            fprintf(stderr, "usage: pondd [-c pond.yaml]\n");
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
    if (!load_config(path, cfg, err) || !unlock_from_env(cfg.unlock_secret_file, key_wrapped(cfg.data_dir) && isatty(0), unlock, err) ||
        !load_key(cfg.data_dir, key, err, unlock) || !ensure_certificate(cfg.data_dir, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }
    DbPtr db = connect_db(cfg.db);
    if (!migrate(db, err)) {
        fprintf(stderr, "pondd: %s\n", err.c_str());
        return 1;
    }

    Service svc(db, key, cfg.data_dir, app().getLoop());
    svc.wait_ms = cfg.events_wait_ms;
    svc.link_address = link_address(cfg); /* what the invites made from the app say */
    svc.shop_settings.stripe_api = cfg.stripe_api;
    /* TLS only carries what members and the Pond say to each other, sealed (spec/09): any certificate will do, the Pond's own
     * or a reverse proxy's in front of it, and nothing depends on which. */
    std::string cert = cfg.data_dir + "/cert.pem";
    /* voice channels (docs/voice.md): one UDP port, ports.voice */
    std::unique_ptr<Voice> voice;
    if (cfg.voice.on && Voice::built()) {
        VoiceSettings vs;
        vs.port = cfg.voice_port;
        vs.bind = cfg.listen == "0.0.0.0" || cfg.listen == "::" ? "" : cfg.listen;
        vs.max_in_channel = cfg.voice.max_in_channel;
        voice = std::make_unique<Voice>(svc, vs, app().getLoop());
        svc.voice_on = true;
        svc.voice_now = [v = voice.get()](const std::set<int64_t> &hidden) { return v->now_json(hidden); };
    }
    Routes routes(svc, voice.get());
    /* every request goes to the routes, whatever its path and method, so that nothing is answered differently from an
     * unknown path (no 405s) */
    app().registerHandlerViaRegex(
        "/.*", [&routes](HttpRequestPtr req) -> Task<HttpResponsePtr> { co_return co_await routes.handle(std::move(req)); },
        {Get, Post, Put, Delete, Patch, Options, Head});
    app().setCustom404Page(Routes::not_found(), false);

    auto stop = [&svc, &voice] {
        LOG_INFO << "stopping";
        if (voice)
            voice->stop(); /* every voice connection closed */
        svc.stop(); /* answers everyone waiting for events, then gives the answers a moment to go out */
        app().getLoop()->runAfter(0.3, [] { app().quit(); });
    };
    app()
        .setLogLevel(trantor::Logger::kInfo)
        .addListener(cfg.listen, (uint16_t)cfg.chat_port, true, cert, cfg.data_dir + "/key.pem")
        .setThreadNum(cfg.threads)
        .enableServerHeader(false)
        .setClientMaxBodySize(2 << 20) /* a chunk of a file and its headers; the routes refuse more than each takes, with a 404 */
        .setClientMaxMemoryBodySize(2 << 20)
        .setIdleConnectionTimeout(120)
        .setTermSignalHandler(stop)
        .setIntSignalHandler(stop);
    app().getLoop()->queueInLoop([&] {
        svc.watch();
        if (voice) {
            voice->start();
            LOG_INFO << "voice port: " << cfg.voice_port << " (UDP, voice and video)";
        }
        for (const std::string &n : cfg.notes)
            LOG_WARN << n;
        LOG_INFO << "Pond " << key.id << " listening on " << cfg.listen << ", chat port: " << cfg.chat_port << " (TCP)";
    });
    app().run();
    return 0;
}
