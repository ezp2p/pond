#include "voice.h"

#include "json.h"
#include "voiceserver.h"

#include <drogon/HttpClient.h>
#include <trantor/utils/Logger.h>

#ifdef POND_HAVE_VOICE
#include <puddle_sfu.hpp>
#endif

#include <cstdlib>
#include <chrono>
#include <deque>
#include <mutex>
#include <thread>

namespace pond {

namespace {

/* Run `fn` on a thread of its own and resume where the coroutine was (a loop thread) with what it gave: setting up a
 * connection waits on libdatachannel's threads, which a loop thread must not. */
struct OffLoop {
    std::function<Answer()> fn;
    Answer result;
    bool await_ready() { return false; }
    void await_suspend(std::coroutine_handle<> h)
    {
        trantor::EventLoop *loop = trantor::EventLoop::getEventLoopOfCurrentThread();
        std::thread([this, h, loop] {
            result = fn();
            if (loop)
                loop->queueInLoop([h] { h.resume(); });
            else
                h.resume();
        }).detach();
    }
    Answer await_resume() { return std::move(result); }
};

constexpr const char *OWN = "pond"; /* the Pond's own voice server, among a channel's choices */

/* someone in a voice channel, wherever it is carried */
struct Person {
    int64_t channel = 0;
    std::string member;
    int slot = 0;
    bool muted = false, deafened = false, camera = false, screen = false, server_muted = false, speak = true, video = true;
    bool operator==(const Person &) const = default;
};

std::string json_of(const Person &p)
{
    return "{\"channel\":" + std::to_string(p.channel) + ",\"member\":" + jstr(p.member) + ",\"slot\":" + std::to_string(p.slot) +
           ",\"muted\":" + (p.muted ? "true" : "false") + ",\"deafened\":" + (p.deafened ? "true" : "false") +
           ",\"camera\":" + (p.camera ? "true" : "false") + ",\"screen\":" + (p.screen ? "true" : "false") +
           ",\"server_muted\":" + (p.server_muted ? "true" : "false") + ",\"speak\":" + (p.speak ? "true" : "false") +
           ",\"video\":" + (p.video ? "true" : "false") + "}";
}

std::string left_json(const Person &p, const std::string &by)
{
    return "{\"channel\":" + std::to_string(p.channel) + ",\"member\":" + jstr(p.member) +
           (by.empty() ? std::string() : ",\"by\":" + jstr(by)) + "}";
}

std::string rights_json(int64_t may)
{
    return std::string("\"speak\":") + ((may & SPEAK) ? "true" : "false") + ",\"video\":" + ((may & VIDEO) ? "true" : "false");
}

std::string room_of(int64_t channel) { return std::to_string(channel); }
int64_t channel_in(const std::string &room) { return strtoll(room.c_str(), nullptr, 10); }

/* a voice-only pondd the Pond uses */
struct Remote {
    std::string address, secret, location;
    drogon::HttpClientPtr client; /* kept: one connection, not one for every question */
    bool reachable = false, logged = false;
    std::map<std::string, Person> here; /* by member, as it last said */
};

/* Kept in `shared` (shared.h), so that every pondd of the Pond knows: what each voice server last said, and who joined where */
constexpr int64_t UP_MS = 15 * 1000, ASK_MS = 6 * 1000, JOINED_MS = 24LL * 3600 * 1000, PICKED_MS = 10 * 1000;

std::string here_json(const std::map<std::string, Person> &here)
{
    std::string out;
    for (const auto &[member, p] : here)
        out += (out.empty() ? "" : ",") + json_of(p);
    return "{\"here\":[" + out + "]}";
}

std::map<std::string, Person> people(const Json::Value &said)
{
    std::map<std::string, Person> out;
    for (const Json::Value &p : said["here"]) {
        Person who{p["channel"].asInt64(), p["member"].asString(), p["slot"].asInt(), p["muted"].asBool(),
                   p["deafened"].asBool(), p["camera"].asBool(), p["screen"].asBool(), p["server_muted"].asBool(),
                   p["speak"].asBool(), p["video"].asBool()};
        out.emplace(who.member, who);
    }
    return out;
}

std::map<std::string, Person> people(const std::string &kept)
{
    Json::Value v;
    return !kept.empty() && parse_object(kept, v) ? people(v) : std::map<std::string, Person>();
}

} // namespace

/* The forwarding is libpuddle's puddle_sfu (third_party/protocol/voice), here or in the voice servers; here is what is the
 * Pond's: who may, which server, and telling the members. */
struct Voice::Impl : std::enable_shared_from_this<Voice::Impl> {
    Service &svc;
    VoiceSettings set;
    trantor::EventLoop *loop;
    std::mutex mu;
    /* events to send, in order: one coroutine sends them, one after another */
    std::deque<std::pair<std::string, std::string>> pending;
    bool sending = false, checking = false, loading = false, stopped = false;
    std::map<std::string, Remote> remotes;            /* by id */
    trantor::TimerId timer{};
    unsigned ticks = 0;
#ifdef POND_HAVE_VOICE
    std::unique_ptr<puddle_sfu::Sfu> sfu;
#endif

    Impl(Service &s, VoiceSettings v, trantor::EventLoop *l) : svc(s), set(std::move(v)), loop(l) {}

    /* ---- the Pond's own voice ---- */

    bool own() const
    {
#ifdef POND_HAVE_VOICE
        return sfu != nullptr;
#else
        return false;
#endif
    }

#ifdef POND_HAVE_VOICE
    static Person person_of(const puddle_sfu::Presence &p)
    {
        return Person{channel_in(p.room), p.member, p.slot, p.muted, p.deafened, p.camera, p.screen, p.server_muted, p.rights.speak,
                      p.rights.video};
    }

    void open()
    {
        std::weak_ptr<Impl> weak = shared_from_this();
        puddle_sfu::Settings cfg;
        cfg.port = set.port;
        cfg.bind = set.bind;
        cfg.max_in_room = set.max_in_channel;
        cfg.connect_ms = set.connect_ms;
        cfg.lost_ms = set.lost_ms;
        puddle_sfu::Host host;
        host.changed = [weak](const puddle_sfu::Presence &p) {
            if (auto self = weak.lock())
                self->announce("voice", json_of(person_of(p)));
        };
        host.left = [weak](const std::string &room, const std::string &member, const std::string &by) {
            if (auto self = weak.lock()) /* `by`: the moderator who disconnected them */
                self->announce("voice_left", left_json(Person{channel_in(room), member}, by));
        };
        host.silenced = [weak](const std::string &member) {
            auto self = weak.lock();
            return self && self->svc.muted_until(member) >= 0;
        };
        host.log = [](const std::string &line) { LOG_INFO << "voice: " << line; };
        host.check = [weak] {
            auto self = weak.lock();
            if (!self || !self->loop)
                return;
            self->loop->queueInLoop([weak] {
                if (auto self = weak.lock())
                    drogon::async_run([self]() -> Task<> { co_await self->check(); });
            });
        };
        sfu = std::make_unique<puddle_sfu::Sfu>(std::move(cfg), std::move(host));
    }
#endif

    void announce(std::string kind, std::string data)
    {
        std::lock_guard<std::mutex> g(mu);
        pending.emplace_back(std::move(kind), std::move(data));
        if (sending || !loop)
            return;
        sending = true;
        std::weak_ptr<Impl> weak = shared_from_this();
        loop->queueInLoop([weak] {
            if (auto self = weak.lock())
                drogon::async_run([self]() -> Task<> { co_await self->send_events(); });
        });
    }

    Task<> send_events()
    {
        for (;;) {
            std::pair<std::string, std::string> e;
            {
                std::lock_guard<std::mutex> g(mu);
                if (pending.empty()) {
                    sending = false;
                    co_return;
                }
                e = std::move(pending.front());
                pending.pop_front();
            }
            co_await svc.voice_event(e.first, e.second);
        }
    }

    /* ---- the other voice servers ---- */

    /* Ask one: `fields` are the request's, without braces. nullopt if it didn't answer. */
    static Task<std::optional<Json::Value>> call(drogon::HttpClientPtr client, std::string secret, std::string fields)
    {
        const int64_t ts = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        const std::string body = voicewire::seal(secret, voicewire::request_aad(), "{\"ts\":" + std::to_string(ts) + "," + fields + "}");
        voicewire::Nonce nonce;
        if (body.empty())
            co_return std::nullopt;
        memcpy(nonce.data(), body.data(), nonce.size());
        auto req = drogon::HttpRequest::newHttpRequest();
        req->setMethod(drogon::Post);
        req->setPath(voicewire::PATH);
        req->setBody(body);
        try {
            auto resp = co_await client->sendRequestCoro(req, 5.0);
            if (resp->getStatusCode() != drogon::k200OK)
                co_return std::nullopt;
            const std::optional<std::string> text = voicewire::open(secret, voicewire::answer_aad(nonce), resp->getBody(), nullptr);
            Json::Value out;
            if (!text || !parse_object(*text, out))
                co_return std::nullopt;
            co_return out;
        } catch (const std::exception &) {
            co_return std::nullopt;
        }
    }

    Task<std::optional<Json::Value>> ask(std::string id, std::string fields)
    {
        drogon::HttpClientPtr client;
        std::string secret;
        {
            std::lock_guard<std::mutex> g(mu);
            auto it = remotes.find(id);
            if (it == remotes.end())
                co_return std::nullopt;
            client = it->second.client, secret = it->second.secret;
        }
        std::optional<Json::Value> out = co_await call(client, secret, fields);
        co_return out;
    }

    /* what `id` said of who is there (nullopt: nothing, so as far as we can say nobody is), and members told what changed.
     * Swapping what is kept for what was said tells each change to one pondd only. */
    Task<> take(std::string id, std::optional<Json::Value> said)
    {
        std::map<std::string, Person> now;
        if (said) {
            now = people(*said);
            co_await svc.shared().put("voice:up:" + id, "1", UP_MS);
        } else {
            co_await svc.shared().getdel("voice:up:" + id);
        }
        const std::string before = co_await svc.shared().swap("voice:at:" + id, here_json(now));
        std::string location;
        bool moved_house = false;
        {
            std::lock_guard<std::mutex> g(mu);
            auto it = remotes.find(id);
            if (it == remotes.end())
                co_return;
            Remote &r = it->second;
            if (r.logged != said.has_value()) {
                if (said)
                    LOG_INFO << "voice server " << r.address << " answers";
                else
                    LOG_WARN << "voice server " << r.address << " doesn't answer";
            }
            r.logged = r.reachable = said.has_value();
            if (said) {
                location = (*said)["location"].asString();
                if (voicewire::location_ok(location) && location != r.location)
                    r.location = location, moved_house = true;
            }
            r.here = now;
        }
        for (const auto &[member, was] : people(before)) {
            auto still = now.find(member);
            if (still != now.end() && still->second.channel == was.channel)
                continue;
            const std::string by = co_await svc.shared().getdel("voice:by:" + member);
            announce("voice_left", left_json(was, by));
        }
        const std::map<std::string, Person> had = people(before);
        for (const auto &[member, p] : now) {
            auto was = had.find(member);
            if (was == had.end() || !(was->second == p))
                announce("voice", json_of(p));
        }
        if (moved_house)
            co_await svc.voice_server_location(id, location);
    }

    Task<> poll(std::string id)
    {
        /* one question of a server at a time, across the Pond: an older answer must not come after a newer one */
        const bool mine = co_await svc.shared().claim("voice:ask:" + id, "1", ASK_MS);
        if (!mine)
            co_return;
        std::string silenced;
        {
            std::lock_guard<std::mutex> g(mu);
            auto it = remotes.find(id);
            if (it != remotes.end())
                for (const auto &[member, p] : it->second.here)
                    if (svc.muted_until(member) >= 0)
                        silenced += (silenced.empty() ? "" : ",") + jstr(member);
        }
        std::optional<Json::Value> said = co_await ask(id, "\"op\":\"who\",\"silenced\":[" + silenced + "]");
        co_await take(id, said);
        co_await svc.shared().getdel("voice:ask:" + id);
    }

    /* what other pondds have heard from the voice servers */
    Task<> refresh()
    {
        if (!svc.shared().distributed())
            co_return;
        std::vector<std::string> ids;
        {
            std::lock_guard<std::mutex> g(mu);
            for (const auto &[id, r] : remotes)
                ids.push_back(id);
        }
        for (const std::string &id : ids) {
            const std::string up = co_await svc.shared().get("voice:up:" + id);
            const std::string kept = co_await svc.shared().get("voice:at:" + id);
            std::lock_guard<std::mutex> g(mu);
            auto it = remotes.find(id);
            if (it == remotes.end())
                continue;
            it->second.reachable = !up.empty();
            it->second.here = people(kept);
        }
    }

    /* the voice servers as the database has them: pondctl adds and removes them */
    Task<> load()
    {
        {
            std::lock_guard<std::mutex> g(mu);
            if (loading)
                co_return;
            loading = true;
        }
        try {
            const std::vector<VoiceServer> rows = co_await svc.voice_servers();
            std::vector<std::string> gone;
            {
                std::lock_guard<std::mutex> g(mu);
                std::map<std::string, Remote> next;
                for (const VoiceServer &v : rows) {
                    auto old = remotes.find(v.id);
                    Remote r = old != remotes.end() ? old->second : Remote{};
                    /* the certificate is not checked: what is sent is sealed with the secret the two share */
                    if (!r.client || r.address != v.address)
                        r.client = drogon::HttpClient::newHttpClient("https://" + v.address, loop, false, false);
                    r.address = v.address, r.secret = v.secret;
                    if (old == remotes.end() || !v.location.empty())
                        r.location = v.location;
                    next.emplace(v.id, std::move(r));
                }
                for (const auto &[id, r] : remotes)
                    if (!next.count(id))
                        gone.push_back(id);
                remotes = std::move(next);
                svc.voice_on = own() || !remotes.empty();
            }
            for (const std::string &id : gone) {
                const std::string kept = co_await svc.shared().getdel("voice:at:" + id);
                for (const auto &[member, p] : people(kept))
                    announce("voice_left", left_json(p, ""));
            }
        } catch (const std::exception &e) {
            LOG_ERROR << "voice: " << e.what();
        }
        std::lock_guard<std::mutex> g(mu);
        loading = false;
    }

    void tick()
    {
        {
            std::lock_guard<std::mutex> g(mu);
            if (stopped)
                return;
        }
        auto self = shared_from_this();
        const unsigned n = ticks++;
        drogon::async_run([self, n]() -> Task<> { co_await self->round(n); });
    }

    /* Every pondd keeps up with what is heard; whichever claims the round asks the servers. */
    Task<> round(unsigned n)
    {
        if (n % 5 == 0)
            co_await load();
        co_await refresh();
        const bool mine = co_await svc.shared().claim("job:voice", "1", 900);
        if (!mine)
            co_return;
        std::vector<std::string> ids;
        bool anyone = false;
        {
            std::lock_guard<std::mutex> g(mu);
            for (const auto &[id, r] : remotes) {
                /* an empty or silent one is asked less often */
                if (!r.here.empty() || n % 3 == 0)
                    ids.push_back(id);
                anyone = anyone || !r.here.empty();
            }
        }
        auto self = shared_from_this();
        for (const std::string &id : ids)
            drogon::async_run([self, id]() -> Task<> { co_await self->poll(id); });
        if (anyone && n % 3 == 0) /* the Pond's own are checked as often by its own clock */
            co_await check();
    }

    /* ---- wherever they are ---- */

    std::vector<std::pair<std::string, Person>> everyone() /* (server, person) */
    {
        std::vector<std::pair<std::string, Person>> out;
#ifdef POND_HAVE_VOICE
        if (sfu)
            for (const puddle_sfu::Presence &p : sfu->who())
                out.emplace_back(OWN, person_of(p));
#endif
        std::lock_guard<std::mutex> g(mu);
        for (const auto &[id, r] : remotes)
            for (const auto &[member, p] : r.here)
                out.emplace_back(id, p);
        return out;
    }

    /* the server `member` is on: where they are said to be, else where they last joined */
    Task<std::string> server_of(std::string member)
    {
#ifdef POND_HAVE_VOICE
        if (sfu && !sfu->room_of(member).empty())
            co_return OWN;
#endif
        co_await refresh();
        {
            std::lock_guard<std::mutex> g(mu);
            for (const auto &[id, r] : remotes)
                if (r.here.count(member))
                    co_return id;
        }
        std::string joined = co_await svc.shared().get("voice:on:" + member);
        co_return joined;
    }

    /* Two joining an empty channel through two pondds must get the same server: the first one's choice stands a while, long
     * enough for the server to say who is there. */
    Task<std::string> agreed(int64_t channel, std::string choice, std::string picked)
    {
        if (!svc.shared().distributed() || picked.empty())
            co_return picked;
        for (const auto &[id, p] : everyone())
            if (p.channel == channel && id == picked)
                co_return picked;
        const std::string key = "voice:channel:" + std::to_string(channel);
        const bool first = co_await svc.shared().claim(key, picked, PICKED_MS);
        if (first)
            co_return picked;
        const std::string other = co_await svc.shared().get(key);
        std::lock_guard<std::mutex> g(mu);
        auto it = remotes.find(other);
        if (it != remotes.end() && it->second.reachable && voicewire::matches(choice, other, it->second.location))
            co_return other;
        co_return picked;
    }

    /* Members removed, banned or gone, channels deleted, and channels a member may no longer see (docs/design.md, "Roles for
     * channels"): done by pondctl or another route, so asked of the database */
    Task<> check()
    {
        {
            std::lock_guard<std::mutex> g(mu);
            if (checking)
                co_return;
            checking = true;
        }
        std::vector<std::pair<std::string, int64_t>> here;
        std::vector<std::string> where;
#ifdef POND_HAVE_VOICE
        if (sfu)
            for (auto &[member, room] : sfu->present()) {
                here.emplace_back(member, channel_in(room));
                where.push_back(OWN);
            }
#endif
        {
            std::lock_guard<std::mutex> g(mu);
            for (const auto &[id, r] : remotes)
                for (const auto &[member, p] : r.here) {
                    here.emplace_back(member, p.channel);
                    where.push_back(id);
                }
        }
        try {
            auto rights = co_await svc.voice_rights(here);
            for (size_t i = 0; i < here.size(); i++) {
                if (where[i] == OWN) {
#ifdef POND_HAVE_VOICE
                    if (!rights[i])
                        sfu->remove(here[i].first, room_of(here[i].second),
                                    "no longer a member, the channel went, or they may no longer connect to it");
                    else /* a role or the channel changed */
                        sfu->allow(here[i].first, room_of(here[i].second),
                                   puddle_sfu::Rights{(rights[i] & SPEAK) != 0, (rights[i] & VIDEO) != 0});
#endif
                } else {
                    const std::string about = "\"member\":" + jstr(here[i].first) + ",\"channel\":" + std::to_string(here[i].second);
                    co_await ask(where[i], !rights[i] ? "\"op\":\"remove\"," + about : "\"op\":\"allow\"," + about + "," + rights_json(rights[i]));
                }
            }
        } catch (const std::exception &e) {
            LOG_ERROR << "voice: " << e.what();
        }
        std::lock_guard<std::mutex> g(mu);
        checking = false;
    }

    /* Which server `channel` is carried on, for one joining: where people already are, else the allowed one with the fewest
     * in voice (the Pond's own first among equals). "" for none. */
    std::string pick(int64_t channel, const std::string &choice)
    {
        const std::vector<std::pair<std::string, Person>> all = everyone();
        std::map<std::string, size_t> load;
        for (const auto &[id, p] : all)
            load[id]++;
        std::vector<std::string> allowed;
        if (own() && voicewire::matches(choice, OWN, set.location))
            allowed.push_back(OWN);
        {
            std::lock_guard<std::mutex> g(mu);
            for (const auto &[id, r] : remotes)
                if (r.reachable && voicewire::matches(choice, id, r.location))
                    allowed.push_back(id);
        }
        for (const auto &[id, p] : all)
            if (p.channel == channel && std::find(allowed.begin(), allowed.end(), id) != allowed.end())
                return id;
        std::string best;
        for (const std::string &id : allowed)
            if (best.empty() || load[id] < load[best])
                best = id;
        return best;
    }

    /* out of `server`, when they go to another */
    Task<> let_go(std::string member, std::string server)
    {
        if (server == OWN) {
#ifdef POND_HAVE_VOICE
            if (sfu)
                sfu->disconnect(member, "");
#endif
        } else if (!server.empty()) {
            co_await ask(server, "\"op\":\"disconnect\",\"member\":" + jstr(member));
            co_await poll(server);
        }
    }
};

Voice::Voice(Service &svc, VoiceSettings settings, trantor::EventLoop *loop) : impl_(std::make_shared<Impl>(svc, std::move(settings), loop))
{
#ifdef POND_HAVE_VOICE
    if (impl_->set.own)
        impl_->open();
#endif
}

Voice::~Voice()
{
    stop();
}

bool Voice::built()
{
#ifdef POND_HAVE_VOICE
    return true;
#else
    return false;
#endif
}

void Voice::start()
{
#ifdef POND_HAVE_VOICE
    if (impl_->sfu)
        impl_->sfu->start();
#endif
    impl_->svc.voice_on = impl_->own();
    if (!impl_->loop)
        return;
    std::weak_ptr<Impl> weak = impl_;
    impl_->loop->queueInLoop([weak] {
        if (auto self = weak.lock())
            self->tick();
    });
    impl_->timer = impl_->loop->runEvery(1.0, [weak] {
        if (auto self = weak.lock())
            self->tick();
    });
}

void Voice::stop()
{
    bool was;
    {
        std::lock_guard<std::mutex> g(impl_->mu);
        was = impl_->stopped;
        impl_->stopped = true;
    }
    if (!was && impl_->loop && impl_->timer)
        impl_->loop->invalidateTimer(impl_->timer);
#ifdef POND_HAVE_VOICE
    if (impl_->sfu)
        impl_->sfu->stop();
#endif
}

Task<Answer> Voice::join(std::string member, int64_t channel, std::string sdp, int udp, std::string peer_ip)
{
    auto impl = impl_;
    const bool voice = co_await impl->svc.is_voice_channel(channel, member);
    if (!voice)
        co_return fail(404, "no_channel");
    const int64_t rights = co_await impl->svc.permissions_in(member, channel);
    const std::string choice = co_await impl->svc.voice_choice(channel);
    co_await impl->refresh();
    const std::string server = co_await impl->agreed(channel, choice, impl->pick(channel, choice));
    if (server.empty())
        co_return fail(409, "no_voice_server");
    const std::string before = co_await impl->server_of(member);
    if (before != server)
        co_await impl->let_go(member, before);
    if (server == OWN) {
#ifdef POND_HAVE_VOICE
        /* a named awaiter: its thread writes the answer back through `this`, so it must stay put until then (docs/design.md) */
        OffLoop off{[impl, member, channel, sdp, udp, peer_ip, rights] {
                        puddle_sfu::Joined j = impl->sfu->join(room_of(channel), member, sdp, udp, peer_ip,
                                                               puddle_sfu::Rights{(rights & SPEAK) != 0, (rights & VIDEO) != 0});
                        if (j.status != 200)
                            return fail(j.status, j.error);
                        return Answer{200, "{\"session\":" + jstr(j.session) + ",\"sdp\":" + jstr(j.sdp) + ",\"udp\":" + std::to_string(j.udp) +
                                               ",\"slot\":" + std::to_string(j.slot) + "}"};
                    },
                    {}};
        Answer a = co_await off;
        if (a.status == 200)
            co_await impl->svc.shared().put("voice:on:" + member, server, JOINED_MS);
        co_return a;
#endif
    }
    const std::string fields = "\"op\":\"join\",\"member\":" + jstr(member) + ",\"channel\":" + std::to_string(channel) + ",\"sdp\":" + jstr(sdp) +
                               ",\"udp\":" + std::to_string(udp) + ",\"ip\":" + jstr(peer_ip) + "," + rights_json(rights);
    const std::optional<Json::Value> said = co_await impl->ask(server, fields);
    if (!said)
        co_return fail(409, "no_voice_server");
    const int status = (*said)["status"].asInt();
    if (status != 200)
        co_return fail(status ? status : 500, (*said)["error"].asString().c_str());
    co_await impl->svc.shared().put("voice:on:" + member, server, JOINED_MS);
    co_return Answer{200, "{\"session\":" + jstr((*said)["session"].asString()) + ",\"sdp\":" + jstr((*said)["sdp"].asString()) +
                              ",\"udp\":" + std::to_string((*said)["udp"].asInt()) + ",\"slot\":" + std::to_string((*said)["slot"].asInt()) + "}"};
}

/* state, watch and leave on another server: it says whether the session was theirs */
static Task<Answer> remote(std::shared_ptr<Voice::Impl> impl, std::string server, std::string fields)
{
    if (server.empty() || server == OWN)
        co_return fail(404, "no_session");
    const std::optional<Json::Value> said = co_await impl->ask(server, fields);
    if (!said || !(*said)["ok"].asBool())
        co_return fail(404, "no_session");
    co_await impl->poll(server);
    co_return Answer{204, ""};
}

static std::string whose(const std::string &op, const std::string &member, const std::string &session)
{
    return "\"op\":\"" + op + "\",\"member\":" + jstr(member) + ",\"session\":" + jstr(session);
}

Task<Answer> Voice::state(std::string member, std::string session, std::optional<bool> muted, std::optional<bool> deafened,
                          std::optional<bool> camera, std::optional<bool> screen)
{
#ifdef POND_HAVE_VOICE
    if (impl_->sfu && impl_->sfu->state(member, session, muted, deafened, camera, screen))
        co_return Answer{204, ""};
#endif
    std::string fields = whose("state", member, session);
    auto flag = [&fields](const char *name, std::optional<bool> v) {
        if (v)
            fields += std::string(",\"") + name + "\":" + (*v ? "true" : "false");
    };
    flag("muted", muted);
    flag("deafened", deafened);
    flag("camera", camera);
    flag("screen", screen);
    const std::string on = co_await impl_->server_of(member);
    Answer a = co_await remote(impl_, on, fields);
    co_return a;
}

Task<Answer> Voice::watch(std::string member, std::string session, std::map<int, std::string> tracks)
{
#ifdef POND_HAVE_VOICE
    if (impl_->sfu && impl_->sfu->watch(member, session, tracks))
        co_return Answer{204, ""};
#endif
    std::string list;
    for (const auto &[n, who] : tracks)
        list += (list.empty() ? "" : ",") + ("\"v" + std::to_string(n) + "\":" + jstr(who));
    const std::string on = co_await impl_->server_of(member);
    Answer a = co_await remote(impl_, on, whose("watch", member, session) + ",\"tracks\":{" + list + "}");
    co_return a;
}

Task<Answer> Voice::leave(std::string member, std::string session)
{
#ifdef POND_HAVE_VOICE
    if (impl_->sfu && impl_->sfu->leave(member, session))
        co_return Answer{204, ""};
#endif
    const std::string on = co_await impl_->server_of(member);
    Answer a = co_await remote(impl_, on, whose("leave", member, session));
    co_return a;
}

Task<> Voice::refresh()
{
    auto impl = impl_;
    co_await impl->refresh();
}

int64_t Voice::channel_of(const std::string &member)
{
    for (const auto &[id, p] : impl_->everyone())
        if (p.member == member)
            return p.channel;
#ifdef POND_HAVE_VOICE
    return impl_->sfu ? channel_in(impl_->sfu->room_of(member)) : 0; /* one still connecting */
#else
    return 0;
#endif
}

Task<Answer> Voice::moderate(std::string by, std::string target, std::optional<bool> muted)
{
    auto impl = impl_;
    const std::string server = co_await impl->server_of(target);
    const int64_t where = channel_of(target);
    bool done = false;
    if (server == OWN) {
#ifdef POND_HAVE_VOICE
        done = muted ? impl->sfu->mute(target, *muted) : impl->sfu->disconnect(target, by);
#endif
    } else if (!server.empty()) {
        if (!muted)
            co_await impl->svc.shared().put("voice:by:" + target, by, JOINED_MS);
        const std::optional<Json::Value> said = co_await impl->ask(
            server, muted ? "\"op\":\"mute\",\"member\":" + jstr(target) + ",\"muted\":" + (*muted ? "true" : "false")
                          : "\"op\":\"disconnect\",\"member\":" + jstr(target));
        done = said && (*said)["ok"].asBool();
        co_await impl->poll(server);
    }
    if (!done)
        co_return fail(404, "no_session");
    co_await impl->svc.log_admin(by, !muted ? "voice_disconnect" : *muted ? "voice_mute" : "voice_unmute", target,
                                 "channel " + std::to_string(where));
    co_return Answer{204, ""};
}

std::string Voice::now_json(const std::set<int64_t> &hidden)
{
    std::string out = "[";
    for (const auto &[id, p] : impl_->everyone())
        if (!hidden.count(p.channel))
            out += (out.size() > 1 ? "," : "") + json_of(p);
    return out + "]";
}

std::string Voice::servers_json()
{
    std::string out;
    if (impl_->own())
        out = "{\"id\":\"pond\",\"address\":\"\",\"location\":" + jstr(impl_->set.location) + "}";
    std::lock_guard<std::mutex> g(impl_->mu);
    for (const auto &[id, r] : impl_->remotes)
        out += (out.empty() ? "" : ",") + ("{\"id\":" + jstr(id) + ",\"address\":" + jstr(r.address) + ",\"location\":" + jstr(r.location) + "}");
    return "[" + out + "]";
}

} // namespace pond
