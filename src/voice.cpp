#include "voice.h"

#include "json.h"

#include <trantor/utils/Logger.h>

#ifdef POND_HAVE_VOICE
#include <puddle_sfu.hpp>
#endif

#include <cstdlib>
#include <deque>
#include <mutex>
#include <thread>

namespace pond {

#ifndef POND_HAVE_VOICE

/* Built without libdatachannel: no voice. pondd makes no Voice then; these are never reached. */
struct Voice::Impl {};
Voice::Voice(Service &, VoiceSettings, trantor::EventLoop *) {}
Voice::~Voice() = default;
bool Voice::built() { return false; }
void Voice::start() {}
void Voice::stop() {}
Task<Answer> Voice::join(std::string, int64_t, std::string, int, std::string) { co_return fail(404, "no_channel"); }
Answer Voice::state(const std::string &, const std::string &, std::optional<bool>, std::optional<bool>, std::optional<bool>, std::optional<bool>)
{
    return fail(404, "no_session");
}
Answer Voice::watch(const std::string &, const std::string &, const std::map<int, std::string> &) { return fail(404, "no_session"); }
Answer Voice::leave(const std::string &, const std::string &) { return fail(404, "no_session"); }
int64_t Voice::channel_of(const std::string &) { return 0; }
Task<Answer> Voice::moderate(std::string, std::string, std::optional<bool>) { co_return fail(404, "no_session"); }
std::string Voice::now_json(const std::set<int64_t> &) { return "[]"; }

#else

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

std::string room_of(int64_t channel) { return std::to_string(channel); }
int64_t channel_in(const std::string &room) { return strtoll(room.c_str(), nullptr, 10); }

std::string json_of(const puddle_sfu::Presence &p)
{
    return "{\"channel\":" + p.room + ",\"member\":" + jstr(p.member) + ",\"slot\":" + std::to_string(p.slot) +
           ",\"muted\":" + (p.muted ? "true" : "false") + ",\"deafened\":" + (p.deafened ? "true" : "false") +
           ",\"camera\":" + (p.camera ? "true" : "false") + ",\"screen\":" + (p.screen ? "true" : "false") +
           ",\"server_muted\":" + (p.server_muted ? "true" : "false") + ",\"speak\":" + (p.rights.speak ? "true" : "false") +
           ",\"video\":" + (p.rights.video ? "true" : "false") + "}";
}

puddle_sfu::Rights rights_of(int64_t may)
{
    return puddle_sfu::Rights{(may & SPEAK) != 0, (may & VIDEO) != 0};
}

} // namespace

/* The forwarding is libpuddle's puddle_sfu (third_party/protocol/voice); here is what is the Pond's: who may, and telling
 * the members. */
struct Voice::Impl : std::enable_shared_from_this<Voice::Impl> {
    Service &svc;
    VoiceSettings set;
    trantor::EventLoop *loop;
    std::mutex mu;
    /* events to send, in order: one coroutine sends them, one after another */
    std::deque<std::pair<std::string, std::string>> pending;
    bool sending = false, checking = false;
    std::unique_ptr<puddle_sfu::Sfu> sfu;

    Impl(Service &s, VoiceSettings v, trantor::EventLoop *l) : svc(s), set(std::move(v)), loop(l) {}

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
                self->announce("voice", json_of(p));
        };
        host.left = [weak](const std::string &room, const std::string &member, const std::string &by) {
            if (auto self = weak.lock()) /* `by`: the moderator who disconnected them */
                self->announce("voice_left", "{\"channel\":" + room + ",\"member\":" + jstr(member) +
                                                 (by.empty() ? std::string() : ",\"by\":" + jstr(by)) + "}");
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
        for (auto &[member, room] : sfu->present())
            here.emplace_back(member, channel_in(room));
        try {
            auto rights = co_await svc.voice_rights(here);
            for (size_t i = 0; i < here.size(); i++)
                if (!rights[i])
                    sfu->remove(here[i].first, room_of(here[i].second),
                                "no longer a member, the channel went, or they may no longer connect to it");
                else /* a role or the channel changed */
                    sfu->allow(here[i].first, room_of(here[i].second), rights_of(rights[i]));
        } catch (const std::exception &e) {
            LOG_ERROR << "voice: " << e.what();
        }
        std::lock_guard<std::mutex> g(mu);
        checking = false;
    }
};

Voice::Voice(Service &svc, VoiceSettings settings, trantor::EventLoop *loop) : impl_(std::make_shared<Impl>(svc, std::move(settings), loop))
{
    impl_->open();
}

Voice::~Voice()
{
    stop();
}

bool Voice::built()
{
    return true;
}

void Voice::start()
{
    impl_->sfu->start();
}

void Voice::stop()
{
    impl_->sfu->stop();
}

Task<Answer> Voice::join(std::string member, int64_t channel, std::string sdp, int udp, std::string peer_ip)
{
    const bool voice = co_await impl_->svc.is_voice_channel(channel, member);
    if (!voice)
        co_return fail(404, "no_channel");
    const int64_t rights = co_await impl_->svc.permissions_in(member, channel);
    auto impl = impl_;
    /* a named awaiter: its thread writes the answer back through `this`, so it must stay put until then (docs/design.md) */
    OffLoop off{[impl, member, channel, sdp, udp, peer_ip, rights] {
                    puddle_sfu::Joined j = impl->sfu->join(room_of(channel), member, sdp, udp, peer_ip, rights_of(rights));
                    if (j.status != 200)
                        return fail(j.status, j.error);
                    return Answer{200, "{\"session\":" + jstr(j.session) + ",\"sdp\":" + jstr(j.sdp) + ",\"udp\":" + std::to_string(j.udp) +
                                           ",\"slot\":" + std::to_string(j.slot) + "}"};
                },
                {}};
    Answer a = co_await off;
    co_return a;
}

Answer Voice::state(const std::string &member, const std::string &session, std::optional<bool> muted, std::optional<bool> deafened,
                    std::optional<bool> camera, std::optional<bool> screen)
{
    if (!impl_->sfu->state(member, session, muted, deafened, camera, screen))
        return fail(404, "no_session");
    return Answer{204, ""};
}

Answer Voice::watch(const std::string &member, const std::string &session, const std::map<int, std::string> &tracks)
{
    if (!impl_->sfu->watch(member, session, tracks))
        return fail(404, "no_session");
    return Answer{204, ""};
}

Answer Voice::leave(const std::string &member, const std::string &session)
{
    if (!impl_->sfu->leave(member, session))
        return fail(404, "no_session");
    return Answer{204, ""};
}

int64_t Voice::channel_of(const std::string &member)
{
    return channel_in(impl_->sfu->room_of(member));
}

Task<Answer> Voice::moderate(std::string by, std::string target, std::optional<bool> muted)
{
    const std::string where = impl_->sfu->room_of(target);
    const bool done = muted ? impl_->sfu->mute(target, *muted) : impl_->sfu->disconnect(target, by);
    if (!done)
        co_return fail(404, "no_session");
    co_await impl_->svc.log_admin(by, !muted ? "voice_disconnect" : *muted ? "voice_mute" : "voice_unmute", target, "channel " + where);
    co_return Answer{204, ""};
}

std::string Voice::now_json(const std::set<int64_t> &hidden)
{
    std::string out = "[";
    for (const puddle_sfu::Presence &p : impl_->sfu->who())
        if (!hidden.count(channel_in(p.room)))
            out += (out.size() > 1 ? "," : "") + json_of(p);
    return out + "]";
}

#endif

} // namespace pond
