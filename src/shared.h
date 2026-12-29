#pragma once

/* What the pondds of one Pond have to agree on besides the database: rate limits, direct messages on their way, who is
 * following, joins half done, and who is in voice. A Pond that is one pondd keeps it in memory; one with `redis:` in
 * pond.yaml keeps it in Redis (or Valkey), so that any number of pondds serve it (docs/scaling.md).
 *
 * All of it is short-lived: losing it is like restarting pondd. No call throws; when Redis doesn't answer, each gives the
 * answer that does least harm, and a rate limit falls back to this process's own. */

#include "config.h"
#include "ratelimit.h"

#include <drogon/utils/coroutine.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pond {

using drogon::Task;

class Shared {
public:
    virtual ~Shared() = default;
    /* more than this process may be using it */
    virtual bool distributed() const { return false; }

    /* One from the bucket `name` keeps for `key`: `burst` at most, one more every `every_ms` (ratelimit.h) */
    virtual Task<bool> take(std::string name, std::string key, double burst, int64_t every_ms) = 0;

    /* Set `key` only if it isn't there: true if this call set it */
    virtual Task<bool> claim(std::string key, std::string value, int64_t ttl_ms) = 0;
    virtual Task<> put(std::string key, std::string value, int64_t ttl_ms) = 0;
    virtual Task<std::string> get(std::string key) = 0;    /* "" for none */
    virtual Task<std::string> getdel(std::string key) = 0; /* "" for none */
    /* `value` in place of what was there, which is returned ("" for nothing): kept until swapped or taken */
    virtual Task<std::string> swap(std::string key, std::string value) = 0;

    /* A queue of at most `max`: the oldest go first. take empties it. */
    virtual Task<> push(std::string key, std::string item, size_t max, int64_t ttl_ms) = 0;
    virtual Task<std::vector<std::string>> take_all(std::string key) = 0;

    /* A set of at most `max`: true if `item` is in it afterwards. take empties it. */
    virtual Task<bool> add(std::string key, std::string item, size_t max, int64_t ttl_ms) = 0;
    virtual Task<std::vector<std::string>> take_set(std::string key) = 0;

    /* Who is following: `member` is until `until_ms`. True if they already were at `now`. */
    virtual Task<bool> mark_present(std::string member, int64_t until_ms, int64_t now) = 0;
    virtual Task<bool> present(std::string member, int64_t now) = 0;
    virtual Task<std::vector<std::string>> everyone_present(int64_t now) = 0;

    /* A line to every pondd of the Pond, this one too. Set the handler before anything publishes. */
    virtual Task<> publish(std::string message) = 0;
    virtual void on_message(std::function<void(const std::string &)> handler) = 0;
};

/* This process's memory: a Pond that is one pondd. */
std::shared_ptr<Shared> memory_shared();

/* The Redis in `cfg`, its keys under `prefix` (the Pond's id, so that Ponds may share one Redis). check_redis() first. */
std::shared_ptr<Shared> redis_shared(const RedisConfig &cfg, const std::string &ip, const std::string &prefix);

/* Is the Redis in `cfg` there, does it take the password, and is it new enough (6.2)? Its address in `ip`. Waits up to
 * `wait_s` seconds for it to answer. */
bool check_redis(const RedisConfig &cfg, int wait_s, std::string &ip, std::string &err);

} // namespace pond
