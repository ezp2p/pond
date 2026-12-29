#include "config.h"
#include "voiceserver.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cstdlib>

namespace pond {

static std::string where(const YAML::Node &n)
{
    return " (line " + std::to_string(n.Mark().line + 1) + ")";
}

static bool scalar(const YAML::Node &n, const std::string &key, std::string &out, std::string &err)
{
    if (!n.IsScalar()) {
        err = key + " must be a single value" + where(n);
        return false;
    }
    out = n.Scalar();
    return true;
}

/* one value, or a list of them: at least one, none empty, none twice */
static bool one_or_more(const YAML::Node &n, const std::string &key, std::vector<std::string> &out, std::string &err)
{
    out.clear();
    if (n.IsSequence()) {
        for (const auto &x : n) {
            std::string s;
            if (!scalar(x, key, s, err))
                return false;
            out.push_back(s);
        }
    } else {
        std::string s;
        if (!scalar(n, key, s, err))
            return false;
        out.push_back(s);
        if (s.empty() && key == "address") { /* address: "" is none, as it always was */
            out.clear();
            return true;
        }
    }
    if (out.empty() || out.size() > ADDRESSES_MAX) {
        err = key + " is one value, or a list of 1 to " + std::to_string(ADDRESSES_MAX) + where(n);
        return false;
    }
    for (size_t i = 0; i < out.size(); i++) {
        if (out[i].empty() || out[i].size() > 255 || out[i].find_first_of(" \t\r\n/?#@\"'\\") != std::string::npos) {
            err = key + ": \"" + out[i] + "\" isn't " + (key == "listen" ? "an IP address" : "a host, or host:port") + where(n);
            return false;
        }
        if (std::count(out.begin(), out.end(), out[i]) > 1) {
            err = key + ": " + out[i] + " is there twice" + where(n);
            return false;
        }
    }
    return true;
}

static bool number(const YAML::Node &n, const std::string &key, long lo, long hi, long &out, std::string &err)
{
    std::string s;
    if (!scalar(n, key, s, err))
        return false;
    char *end = nullptr;
    out = strtol(s.c_str(), &end, 10);
    if (s.empty() || *end || out < lo || out > hi) {
        err = key + " must be a number from " + std::to_string(lo) + " to " + std::to_string(hi) + where(n);
        return false;
    }
    return true;
}

static bool number(const YAML::Node &n, const std::string &key, long lo, long hi, unsigned &out, std::string &err)
{
    long v;
    return number(n, key, lo, hi, v, err) && (out = (unsigned)v, true);
}

static bool database(const YAML::Node &map, DbConfig &db, std::string &err)
{
    if (!map.IsMap()) {
        err = "database must be a map" + where(map);
        return false;
    }
    for (auto it : map) {
        std::string k = it.first.as<std::string>();
        const YAML::Node &v = it.second;
        bool ok = k == "host"          ? scalar(v, "database.host", db.host, err)
                  : k == "port"        ? number(v, "database.port", 1, 65535, db.port, err)
                  : k == "user"        ? scalar(v, "database.user", db.user, err)
                  : k == "password"    ? scalar(v, "database.password", db.password, err)
                  : k == "name"        ? scalar(v, "database.name", db.name, err)
                  : k == "connections" ? number(v, "database.connections", 1, 1000, db.connections, err)
                  : k == "socket"      ? (err = "database.socket is no longer used: set host to localhost for the default socket", false)
                                       : (err = "unknown setting database." + k, false);
        if (!ok)
            return false;
    }
    for (const std::string *v : {&db.host, &db.user, &db.name})
        if (v->empty() || v->find_first_of(" \t'\\") != std::string::npos) {
            err = "database host, user and name must not be empty or have spaces, quotes or backslashes in them";
            return false;
        }
    return true;
}

static bool voice(const YAML::Node &n, VoiceConfig &v, unsigned &old_port, std::string &err)
{
    if (n.IsScalar() && (n.Scalar() == "false" || n.Scalar() == "true")) {
        v.on = n.Scalar() == "true";
        return true;
    }
    if (!n.IsMap()) {
        err = "voice must be false, or a map" + where(n);
        return false;
    }
    for (auto it : n) {
        std::string k = it.first.as<std::string>();
        const YAML::Node &x = it.second;
        bool ok = k == "own"              ? (x.IsScalar() && (x.Scalar() == "true" || x.Scalar() == "false")
                                                ? (v.own = x.Scalar() == "true", v.own_given = true)
                                                : (err = "voice.own is true or false" + where(x), false))
                  : k == "port"           ? number(x, "voice.port", 1, 65535, old_port, err)
                  : k == "max_in_channel" ? number(x, "voice.max_in_channel", 0, 65535, v.max_in_channel, err)
                  : k == "location"       ? scalar(x, "voice.location", v.location, err) &&
                                                (voicewire::location_ok(v.location) ||
                                                 (err = "voice.location is a country (AU) or a state (AU-WA), ISO 3166-2" + where(x), false))
                                          : (err = "unknown setting voice." + k, false);
        if (!ok)
            return false;
    }
    return true;
}

/* redis: {host, port, username, password, database} */
static bool redis(const YAML::Node &n, RedisConfig &r, std::string &err)
{
    if (!n.IsMap()) {
        err = "redis must be a map: host, port, username, password, database" + where(n);
        return false;
    }
    for (auto it : n) {
        const std::string k = it.first.as<std::string>();
        const YAML::Node &x = it.second;
        bool ok = k == "host"       ? scalar(x, "redis.host", r.host, err)
                  : k == "port"     ? number(x, "redis.port", 1, 65535, r.port, err)
                  : k == "username" ? scalar(x, "redis.username", r.username, err)
                  : k == "password" ? scalar(x, "redis.password", r.password, err)
                  : k == "database" ? number(x, "redis.database", 0, 1023, r.database, err)
                                    : (err = "unknown setting redis." + k, false);
        if (!ok)
            return false;
    }
    if (r.host.empty()) {
        err = "redis.host is required";
        return false;
    }
    return true;
}

/* ports: {chat, voice}, both optional */
static bool ports(const YAML::Node &n, unsigned &chat, unsigned &voice, std::string &err)
{
    if (!n.IsMap()) {
        err = "ports must be a map: chat (TCP) and voice (UDP)" + where(n);
        return false;
    }
    for (auto it : n) {
        std::string k = it.first.as<std::string>();
        const YAML::Node &x = it.second;
        bool ok = k == "chat"    ? number(x, "ports.chat", 1, 65535, chat, err)
                  : k == "voice" ? number(x, "ports.voice", 1, 65535, voice, err)
                                 : (err = "unknown setting ports." + k + " (there are two: chat, TCP; voice, UDP)", false);
        if (!ok)
            return false;
    }
    return true;
}

/* shop: {stripe_api: "https://..."} */
static bool shop(const YAML::Node &n, std::string &api, std::string &err)
{
    if (!n.IsMap()) {
        err = "shop is a map";
        return false;
    }
    for (auto it : n) {
        const std::string k = it.first.as<std::string>();
        if (k != "stripe_api") {
            err = "unknown setting shop." + k + " (there is one: stripe_api)";
            return false;
        }
        if (!scalar(it.second, "shop.stripe_api", api, err))
            return false;
        if (api.rfind("https://", 0) != 0 && api.rfind("http://127.0.0.1:", 0) != 0) {
            err = "shop.stripe_api is an https:// address";
            return false;
        }
    }
    return true;
}

bool load_config(const std::string &path, Config &out, std::string &err)
{
    /* given in the file, new names and old: 0 when not */
    unsigned chat = 0, voice_new = 0, port_old = 0, voice_old = 0;
    YAML::Node root;
    try {
        root = YAML::LoadFile(path);
    } catch (const YAML::Exception &e) {
        err = path + ": " + e.what();
        return false;
    }
    bool ok = true;
    if (!root.IsMap()) {
        err = "not a map of settings";
        ok = false;
    }
    for (auto it = root.begin(); ok && it != root.end(); ++it) {
        std::string k = it->first.as<std::string>();
        YAML::Node v = it->second; /* a copy: it-> is a temporary the iterator makes, gone after this line */
        long wait;
        ok = k == "listen"           ? one_or_more(v, "listen", out.listen, err)
             : k == "ports"          ? ports(v, chat, voice_new, err)
             : k == "port"           ? number(v, "port", 1, 65535, port_old, err)
             : k == "address"        ? one_or_more(v, "address", out.addresses, err)
             : k == "data_dir"       ? scalar(v, "data_dir", out.data_dir, err)
             : k == "unlock_secret_file" ? scalar(v, "unlock_secret_file", out.unlock_secret_file, err)
             : k == "threads"        ? number(v, "threads", 0, 1024, out.threads, err)
             : k == "events_wait_ms" ? number(v, "events_wait_ms", 100, 60000, wait, err) && (out.events_wait_ms = (int)wait, true)
             : k == "database"       ? database(v, out.db, err)
             : k == "voice"          ? voice(v, out.voice, voice_old, err)
             : k == "voice_only"     ? (v.IsScalar() && (v.Scalar() == "true" || v.Scalar() == "false")
                                            ? (out.voice_only = v.Scalar() == "true", true)
                                            : (err = "voice_only is true or false", false))
             : k == "redis"          ? redis(v, out.redis, err)
             : k == "shop"           ? shop(v, out.stripe_api, err)
                                     : (err = "unknown setting " + k, false);
    }
    /* the older names: port (now ports.chat) and voice.port (now ports.voice). An older pond.yaml set only port, and voice
     * followed it, so it still does. */
    if (ok && chat && port_old) {
        err = "port and ports.chat are the same setting: keep ports.chat";
        ok = false;
    }
    if (ok && voice_new && voice_old) {
        err = "voice.port and ports.voice are the same setting: keep ports.voice";
        ok = false;
    }
    if (ok) {
        if (port_old)
            out.notes.push_back("pond.yaml: port is now called ports.chat (TCP); it still works, but rename it");
        if (voice_old)
            out.notes.push_back("pond.yaml: voice.port is now called ports.voice (UDP); it still works, but rename it");
        out.chat_port = chat ? chat : port_old ? port_old : out.chat_port;
        unsigned v = voice_new ? voice_new : voice_old;
        out.voice_port = v ? v : out.chat_port;
    }
    if (ok && !out.redis.host.empty() && !out.voice.own_given && !out.voice_only)
        out.voice.own = false;
    if (ok && out.data_dir.empty()) {
        err = "data_dir is required";
        ok = false;
    }
    if (ok && out.voice_only && !out.voice.on) {
        err = "voice_only with voice: false leaves nothing to do";
        ok = false;
    }
    if (!ok)
        err = path + ": " + err;
    return ok;
}

std::string link_address(const Config &c)
{
    if (!c.addresses.empty())
        return c.addresses.front();
    const std::string &l = c.listen.front();
    std::string host = l == "0.0.0.0" || l == "::" ? "127.0.0.1" : l;
    if (host.find(':') != std::string::npos)
        host = "[" + host + "]";
    return c.chat_port == 443 ? host : host + ":" + std::to_string(c.chat_port);
}

} // namespace pond
