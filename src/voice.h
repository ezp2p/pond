#pragma once

/* Voice channels (docs/voice.md): members drop into one and talk, and a voice server forwards. Each member's Puddle makes one
 * WebRTC connection (it offers, the server answers), sends its owner's voice on an Opus track, camera on an H.264 track
 * (`video`) and a shared screen on another (`screen`), and gets back every other voice in the channel over a data channel,
 * `frames` (a 2-byte slot, a 4-byte RTP timestamp, the Opus frame), and the cameras and screens it asked to watch on its video
 * tracks v1 .. v16. Nothing is decoded on the way.
 *
 * The Pond is a voice server itself (when built with libdatachannel: POND_HAVE_VOICE), and may have others: voice-only pondds
 * (voiceserver.h), added with `pondctl voice add`. A channel says which of them it may use. Either way the members ask the
 * Pond, which decides who may; who is in which channel is kept in memory, the Pond's or the voice server's. Members hear of
 * it as ordinary events (`voice`, `voice_left`), sent once a connection is up, and in /info. */

#include "pond.h"


#include <trantor/net/EventLoop.h>

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>

namespace pond {

constexpr int VOICE_TRACKS = 16; /* cameras one member can watch at once: v1 .. v16 */

struct VoiceSettings {
    bool own = true; /* the Pond carries voice itself (voice.own); not when several pondds serve it */
    unsigned port = 0;           /* the UDP port every connection shares */
    std::string bind;            /* the address to take it on; "" = every one */
    unsigned max_in_channel = 0; /* 0 = no limit but the slots */
    int connect_ms = 20000;      /* a connection not up this long after joining is let go */
    int lost_ms = 10000;         /* nor one that dropped and hasn't come back in this long */
    std::string location;        /* where the Pond is, for channels that ask for a country or state; "" = not said */
};

class Voice {
public:
    /* `loop` runs the events Voice sends (through `svc`), its checks and its asking of other voice servers; it must be
     * running (pondd's main loop). */
    Voice(Service &svc, VoiceSettings settings, trantor::EventLoop *loop);
    ~Voice();
    Voice(const Voice &) = delete;
    Voice &operator=(const Voice &) = delete;

    /* whether the Pond can carry voice itself; without it, voice channels need a voice server */
    static bool built();

    /* Start the checks (deadlines; members and channels that went), and stop: every connection of the Pond's own closed. */
    void start();
    void stop();

    /* `peer_ip` is the address the request came from: the server adds it, at the `udp` the Puddle said, as a candidate. */
    Task<Answer> join(std::string member, int64_t channel, std::string sdp, int udp, std::string peer_ip);
    Task<Answer> state(std::string member, std::string session, std::optional<bool> muted, std::optional<bool> deafened,
                       std::optional<bool> camera, std::optional<bool> screen);
    /* `tracks`: track number (1 .. VOICE_TRACKS) to whose camera goes on it (a member's id), or whose shared screen ("<id>/screen");
     * "" for none */
    Task<Answer> watch(std::string member, std::string session, std::map<int, std::string> tracks);
    Task<Answer> leave(std::string member, std::string session);

    /* What the other pondds of the Pond last heard from the voice servers, before asking channel_of */
    Task<> refresh();

    /* The voice channel `member` is in; 0 for none */
    int64_t channel_of(const std::string &member);
    /* Moderation (docs/voice.md, "Moderation"), checked by the caller: mute `target` for everyone (or unmute), or, with
     * `muted` nullopt, disconnect them */
    Task<Answer> moderate(std::string by, std::string target, std::optional<bool> muted);
    /* Who is in which voice channel now, as /info says it, leaving out the channels in `hidden` */
    std::string now_json(const std::set<int64_t> &hidden);
    /* The voice servers there are, as /info says them: [{id, address, location}]; the Pond's own is "pond", with no address */
    std::string servers_json();

    struct Impl;

private:
    std::shared_ptr<Impl> impl_;
};

} // namespace pond
