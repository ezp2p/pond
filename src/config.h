#pragma once

/* pond.yaml: where pondd listens, what its invite links say, where its files are and which database it uses
 * (docs/design.md, "pond.yaml"). pondd and pondctl read the same file. */

#include <string>
#include <vector>

namespace pond {

struct DbConfig {
    std::string host = "127.0.0.1"; /* "localhost" means the client library's default Unix socket */
    unsigned port = 3306;
    std::string user = "pond";
    std::string password;
    std::string name = "pond";
    unsigned connections = 16;
};

/* Redis, or Valkey: what several pondds of one Pond share (shared.h). No host: one pondd, keeping it in memory. */
struct RedisConfig {
    std::string host;
    unsigned port = 6379;
    std::string username, password;
    unsigned database = 0;
};

/* Voice channels (docs/voice.md): `voice: false` turns them off; otherwise a map, every key optional. */
struct VoiceConfig {
    bool on = true;
    /* the Pond carries voice itself, as well as through voice servers. Not with `redis`, unless said: it lives in one process. */
    bool own = true;
    bool own_given = false;
    unsigned max_in_channel = 0; /* people in one voice channel; 0 = no limit (but the slots: 65535) */
    std::string location;        /* where this voice server is: "", "AU" or "AU-WA" (ISO 3166-2) */
};

struct Config {
    std::vector<std::string> listen{"0.0.0.0"}; /* `listen`: one IP address, or a list */
    /* ports: chat and voice, the same number on two protocols unless said (docs/design.md, "pond.yaml") */
    unsigned chat_port = 443;  /* TCP: HTTPS, everything but voice (joining, channels, messages, files) */
    unsigned voice_port = 0;   /* UDP: voice and video in voice channels; load_config sets it to chat_port when not given */
    /* `address`: host[:port], one or a list (ezp2p/pond#57): how people reach this Pond. The first is what invite links say, and
     * where members' Puddles move to; the others work too (an old address, during a move). Empty: invite links say listen:port,
     * and members are told nothing. */
    std::vector<std::string> addresses;
    std::string data_dir;
    std::string unlock_secret_file; /* a file holding the secret pond.key is wrapped for (key.h); "" for none */
    unsigned threads = 0;       /* threads answering requests; 0 = one per CPU */
    int events_wait_ms = 25000; /* how long a request for events is held open */
    DbConfig db;
    VoiceConfig voice;
    RedisConfig redis;
    /* `voice_only`: no Pond here, only a voice server for one (voiceserver.h); no database */
    bool voice_only = false;
    /* shop: {stripe_api}: where the shop asks Stripe (docs/design.md, "Shop"); only tests change it */
    std::string stripe_api = "https://api.stripe.com";
    std::vector<std::string> notes; /* settings under an older name, still read: pondd logs these so they get renamed */
};

/* Read `path`. false with the reason in `err`. Unknown keys are an error, so a typo is not silently ignored. */
bool load_config(const std::string &path, Config &out, std::string &err);

constexpr size_t ADDRESSES_MAX = 8; /* of each */

/* The address invite links carry: the first `address`, or listen:port when that is a real address. */
std::string link_address(const Config &c);

} // namespace pond
