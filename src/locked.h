#pragma once

/* A locked Pond (ezp2p/pond#60; the wiki's protocol/unlock): pond.key is wrapped and pondd was given nothing that opens it, so it
 * waits for someone who can. It answers one path, and everything else 404, as a Pond answers a stranger:
 *
 *   GET  /unlock/v1?id=<the Pond's id>   what to seal to: a key made at this start, held only in memory, signed by the unlock key
 *   POST /unlock/v1?id=<the Pond's id>   {"kind","enc","sealed"}: a way in's 32-byte key, sealed to it. 204 unlocked, else 404 */

#include "db.h"
#include "key.h"

#include <drogon/HttpRequest.h>
#include <drogon/HttpResponse.h>
#include <drogon/utils/coroutine.h>

#include <atomic>
#include <functional>
#include <optional>

namespace pond {

class Locked {
public:
    /* `opened` is called once, with the key, when it is unlocked. */
    Locked(std::string data_dir, DbPtr db, std::function<void(PondKey)> opened);
    ~Locked();
    /* false (and `err`) if there is no unlock key to prove itself with yet. */
    bool start(std::string &err);
    const std::string &id() const { return key_.id; }
    drogon::Task<drogon::HttpResponsePtr> handle(drogon::HttpRequestPtr req);

private:
    bool open(std::string_view body, PondKey &out) const;
    std::string data_dir_;
    DbPtr db_;
    std::function<void(PondKey)> opened_;
    LockedKey key_;
    unsigned char esk_[32] = {}; /* this start's secret key, only here */
    std::string offer_;          /* GET's answer, the same for as long as it is locked */
    std::atomic<bool> done_{false};
};

/* The other side, for pondctl: what GET answered, checked against pond.key on this machine, and POST's body for it; "" if it isn't
 * a locked pondd with this pond.key. */
std::string unlock_body(const LockedKey &key, std::string_view offer, const std::string &kind, const std::string &kw);

} // namespace pond
