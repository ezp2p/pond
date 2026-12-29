#include "shared.h"

#include <drogon/nosql/RedisClient.h>
#include <hiredis/hiredis.h>
#include <trantor/net/InetAddress.h>
#include <trantor/utils/Logger.h>

#include <netdb.h>
#include <arpa/inet.h>

#include <chrono>
#include <cstring>
#include <deque>
#include <set>
#include <thread>

namespace pond {

namespace {

int64_t clock_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

/* ---- in memory ---- */

class Memory final : public Shared {
public:
    Task<bool> take(std::string name, std::string key, double burst, int64_t every_ms) override
    {
        co_return bucket(name, burst, every_ms).take(key, wall());
    }
    Task<bool> claim(std::string key, std::string value, int64_t ttl_ms) override
    {
        std::lock_guard<std::mutex> g(mu_);
        sweep();
        if (find(values_, key))
            co_return false;
        values_[key] = {std::move(value), until(ttl_ms)};
        co_return true;
    }
    Task<> put(std::string key, std::string value, int64_t ttl_ms) override
    {
        std::lock_guard<std::mutex> g(mu_);
        sweep();
        values_[key] = {std::move(value), until(ttl_ms)};
        co_return;
    }
    Task<std::string> get(std::string key) override
    {
        std::lock_guard<std::mutex> g(mu_);
        auto *v = find(values_, key);
        co_return v ? v->value : std::string();
    }
    Task<std::string> getdel(std::string key) override
    {
        std::lock_guard<std::mutex> g(mu_);
        auto *v = find(values_, key);
        std::string out = v ? std::move(v->value) : std::string();
        values_.erase(key);
        co_return out;
    }
    Task<std::string> swap(std::string key, std::string value) override
    {
        std::lock_guard<std::mutex> g(mu_);
        auto *v = find(values_, key);
        std::string out = v ? std::move(v->value) : std::string();
        values_[key] = {std::move(value), FOREVER};
        co_return out;
    }
    Task<> push(std::string key, std::string item, size_t max, int64_t ttl_ms) override
    {
        std::lock_guard<std::mutex> g(mu_);
        sweep();
        find(lists_, key); /* an expired one goes */
        auto &l = lists_[key];
        while (l.value.size() >= max && !l.value.empty())
            l.value.pop_front();
        l.value.push_back(std::move(item));
        l.until = until(ttl_ms);
        co_return;
    }
    Task<std::vector<std::string>> take_all(std::string key) override
    {
        std::lock_guard<std::mutex> g(mu_);
        std::vector<std::string> out;
        if (auto *l = find(lists_, key))
            out.assign(l->value.begin(), l->value.end());
        lists_.erase(key);
        co_return out;
    }
    Task<bool> add(std::string key, std::string item, size_t max, int64_t ttl_ms) override
    {
        std::lock_guard<std::mutex> g(mu_);
        sweep();
        find(sets_, key);
        auto &s = sets_[key];
        s.until = until(ttl_ms);
        if (!s.value.count(item) && s.value.size() >= max)
            co_return false;
        s.value.insert(std::move(item));
        co_return true;
    }
    Task<std::vector<std::string>> take_set(std::string key) override
    {
        std::lock_guard<std::mutex> g(mu_);
        std::vector<std::string> out;
        if (auto *s = find(sets_, key))
            out.assign(s->value.begin(), s->value.end());
        sets_.erase(key);
        co_return out;
    }
    Task<bool> mark_present(std::string member, int64_t until_ms, int64_t now) override
    {
        std::lock_guard<std::mutex> g(mu_);
        int64_t &u = present_[member];
        const bool was = u >= now;
        u = until_ms;
        co_return was;
    }
    Task<bool> present(std::string member, int64_t now) override
    {
        std::lock_guard<std::mutex> g(mu_);
        auto it = present_.find(member);
        co_return it != present_.end() && it->second >= now;
    }
    Task<std::vector<std::string>> everyone_present(int64_t now) override
    {
        std::lock_guard<std::mutex> g(mu_);
        std::vector<std::string> out;
        for (const auto &[member, u] : present_)
            if (u >= now)
                out.push_back(member);
        co_return out;
    }
    Task<> publish(std::string message) override
    {
        if (handler_)
            handler_(message);
        co_return;
    }
    void on_message(std::function<void(const std::string &)> handler) override { handler_ = std::move(handler); }

private:
    static constexpr int64_t FOREVER = INT64_MAX;
    template <typename T> struct Kept {
        T value;
        int64_t until = FOREVER;
    };
    static int64_t wall()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    }
    static int64_t until(int64_t ttl_ms) { return clock_ms() + ttl_ms; }
    template <typename T> static T *find(std::map<std::string, T> &m, const std::string &key)
    {
        auto it = m.find(key);
        if (it == m.end())
            return nullptr;
        if (it->second.until < clock_ms()) {
            m.erase(it);
            return nullptr;
        }
        return &it->second;
    }
    void sweep() /* what has expired, once a minute */
    {
        const int64_t now = clock_ms();
        if (now < next_sweep_)
            return;
        next_sweep_ = now + 60 * 1000;
        const auto old = [now](const auto &kv) { return kv.second.until < now; };
        std::erase_if(values_, old);
        std::erase_if(lists_, old);
        std::erase_if(sets_, old);
    }
    Keyed &bucket(const std::string &name, double burst, int64_t every_ms)
    {
        std::lock_guard<std::mutex> g(mu_);
        auto &b = buckets_[name];
        if (!b)
            b = std::make_unique<Keyed>(burst, every_ms);
        return *b;
    }

    std::mutex mu_;
    std::map<std::string, std::unique_ptr<Keyed>> buckets_;
    std::map<std::string, Kept<std::string>> values_;
    std::map<std::string, Kept<std::deque<std::string>>> lists_;
    std::map<std::string, Kept<std::set<std::string>>> sets_;
    std::map<std::string, int64_t> present_;
    std::function<void(const std::string &)> handler_;
    int64_t next_sweep_ = 0;
};

/* ---- in Redis ---- */

/* Scripts, for what has to happen at once */
constexpr const char *TAKE =
    "local t=redis.call('TIME') local now=t[1]*1000+math.floor(t[2]/1000) "
    "local b=tonumber(ARGV[1]) local e=tonumber(ARGV[2]) local h=redis.call('HMGET',KEYS[1],'n','at') "
    "local n=tonumber(h[1]) or b local at=tonumber(h[2]) or now "
    "if now>at then n=math.min(b,n+(now-at)/e) end local ok=0 if n>=1 then n=n-1 ok=1 end "
    "redis.call('HSET',KEYS[1],'n',tostring(n),'at',now) redis.call('PEXPIRE',KEYS[1],math.ceil(b*e)+1000) return ok";
constexpr const char *PUSH =
    "redis.call('RPUSH',KEYS[1],ARGV[1]) redis.call('LTRIM',KEYS[1],-tonumber(ARGV[2]),-1) redis.call('PEXPIRE',KEYS[1],ARGV[3]) return 1";
constexpr const char *TAKE_LIST = "local r=redis.call('LRANGE',KEYS[1],0,-1) redis.call('DEL',KEYS[1]) return r";
constexpr const char *ADD =
    "if redis.call('SISMEMBER',KEYS[1],ARGV[1])==0 and redis.call('SCARD',KEYS[1])>=tonumber(ARGV[2]) then return 0 end "
    "redis.call('SADD',KEYS[1],ARGV[1]) redis.call('PEXPIRE',KEYS[1],ARGV[3]) return 1";
constexpr const char *TAKE_SET = "local r=redis.call('SMEMBERS',KEYS[1]) redis.call('DEL',KEYS[1]) return r";
constexpr const char *MARK =
    "local u=redis.call('ZSCORE',KEYS[1],ARGV[1]) redis.call('ZADD',KEYS[1],ARGV[2],ARGV[1]) "
    "if u and tonumber(u)>=tonumber(ARGV[3]) then return 1 end return 0";

using drogon::nosql::RedisResult;

std::string str(const RedisResult &r)
{
    return r.isNil() ? std::string() : r.asString();
}

std::vector<std::string> strs(const RedisResult &r)
{
    std::vector<std::string> out;
    if (!r.isNil())
        for (const RedisResult &x : r.asArray())
            out.push_back(x.asString());
    return out;
}

void failed(const std::exception &e)
{
    LOG_ERROR << "redis: " << e.what();
}

class Redis final : public Shared {
public:
    Redis(const RedisConfig &cfg, const std::string &ip, std::string prefix) : prefix_(std::move(prefix)), local_(std::make_shared<Memory>())
    {
        const bool v6 = ip.find(':') != std::string::npos;
        client_ = drogon::nosql::RedisClient::newRedisClient(trantor::InetAddress(ip, (uint16_t)cfg.port, v6), 4, cfg.password,
                                                             cfg.database, cfg.username);
        client_->setTimeout(3.0);
    }

    bool distributed() const override { return true; }

    Task<bool> take(std::string name, std::string key, double burst, int64_t every_ms) override
    {
        const std::string k = prefix_ + "limit:" + name + ":" + key, b = std::to_string(burst), e = std::to_string(every_ms);
        try {
            auto r = co_await client_->execCommandCoro("EVAL %s 1 %b %s %s", TAKE, k.data(), k.size(), b.c_str(), e.c_str());
            co_return r.asInteger() != 0;
        } catch (const std::exception &x) {
            failed(x);
        }
        const bool ok = co_await local_->take(name, key, burst, every_ms);
        co_return ok;
    }
    Task<bool> claim(std::string key, std::string value, int64_t ttl_ms) override
    {
        const std::string k = prefix_ + key, t = std::to_string(ttl_ms);
        try {
            auto r = co_await client_->execCommandCoro("SET %b %b PX %s NX", k.data(), k.size(), value.data(), value.size(), t.c_str());
            co_return !r.isNil();
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return true; /* better done twice than never */
    }
    Task<> put(std::string key, std::string value, int64_t ttl_ms) override
    {
        const std::string k = prefix_ + key, t = std::to_string(ttl_ms);
        try {
            co_await client_->execCommandCoro("SET %b %b PX %s", k.data(), k.size(), value.data(), value.size(), t.c_str());
        } catch (const std::exception &x) {
            failed(x);
        }
    }
    Task<std::string> get(std::string key) override
    {
        const std::string k = prefix_ + key;
        try {
            auto r = co_await client_->execCommandCoro("GET %b", k.data(), k.size());
            co_return str(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return std::string();
    }
    Task<std::string> getdel(std::string key) override
    {
        const std::string k = prefix_ + key;
        try {
            auto r = co_await client_->execCommandCoro("GETDEL %b", k.data(), k.size());
            co_return str(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return std::string();
    }
    Task<std::string> swap(std::string key, std::string value) override
    {
        const std::string k = prefix_ + key;
        try {
            auto r = co_await client_->execCommandCoro("SET %b %b GET", k.data(), k.size(), value.data(), value.size());
            co_return str(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return value; /* as if nothing changed */
    }
    Task<> push(std::string key, std::string item, size_t max, int64_t ttl_ms) override
    {
        const std::string k = prefix_ + key, m = std::to_string(max), t = std::to_string(ttl_ms);
        try {
            co_await client_->execCommandCoro("EVAL %s 1 %b %b %s %s", PUSH, k.data(), k.size(), item.data(), item.size(), m.c_str(), t.c_str());
        } catch (const std::exception &x) {
            failed(x);
        }
    }
    Task<std::vector<std::string>> take_all(std::string key) override
    {
        const std::string k = prefix_ + key;
        try {
            auto r = co_await client_->execCommandCoro("EVAL %s 1 %b", TAKE_LIST, k.data(), k.size());
            co_return strs(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return std::vector<std::string>();
    }
    Task<bool> add(std::string key, std::string item, size_t max, int64_t ttl_ms) override
    {
        const std::string k = prefix_ + key, m = std::to_string(max), t = std::to_string(ttl_ms);
        try {
            auto r = co_await client_->execCommandCoro("EVAL %s 1 %b %b %s %s", ADD, k.data(), k.size(), item.data(), item.size(), m.c_str(),
                                                       t.c_str());
            co_return r.asInteger() != 0;
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return true;
    }
    Task<std::vector<std::string>> take_set(std::string key) override
    {
        const std::string k = prefix_ + key;
        try {
            auto r = co_await client_->execCommandCoro("EVAL %s 1 %b", TAKE_SET, k.data(), k.size());
            co_return strs(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return std::vector<std::string>();
    }
    Task<bool> mark_present(std::string member, int64_t until_ms, int64_t now) override
    {
        const std::string k = prefix_ + "present", u = std::to_string(until_ms), n = std::to_string(now);
        try {
            auto r = co_await client_->execCommandCoro("EVAL %s 1 %b %b %s %s", MARK, k.data(), k.size(), member.data(), member.size(),
                                                       u.c_str(), n.c_str());
            co_return r.asInteger() != 0;
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return true;
    }
    Task<bool> present(std::string member, int64_t now) override
    {
        const std::string k = prefix_ + "present";
        try {
            auto r = co_await client_->execCommandCoro("ZSCORE %b %b", k.data(), k.size(), member.data(), member.size());
            co_return !r.isNil() && strtod(r.asString().c_str(), nullptr) >= (double)now;
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return false;
    }
    Task<std::vector<std::string>> everyone_present(int64_t now) override
    {
        const std::string k = prefix_ + "present", n = std::to_string(now);
        try {
            co_await client_->execCommandCoro("ZREMRANGEBYSCORE %b -inf (%s", k.data(), k.size(), n.c_str());
            auto r = co_await client_->execCommandCoro("ZRANGE %b 0 -1", k.data(), k.size());
            co_return strs(r);
        } catch (const std::exception &x) {
            failed(x);
        }
        co_return std::vector<std::string>();
    }
    Task<> publish(std::string message) override
    {
        const std::string c = prefix_ + "news";
        try {
            co_await client_->execCommandCoro("PUBLISH %b %b", c.data(), c.size(), message.data(), message.size());
        } catch (const std::exception &x) {
            failed(x);
        }
    }
    void on_message(std::function<void(const std::string &)> handler) override
    {
        subscriber_ = client_->newSubscriber();
        subscriber_->subscribe(prefix_ + "news", [handler = std::move(handler)](const std::string &, const std::string &m) { handler(m); });
    }

private:
    std::string prefix_;
    std::shared_ptr<Shared> local_; /* rate limits, while Redis doesn't answer */
    drogon::nosql::RedisClientPtr client_;
    std::shared_ptr<drogon::nosql::RedisSubscriber> subscriber_;
};

/* One command on a plain connection: false with the reason */
bool command(redisContext *c, std::vector<std::string> args, std::string &out, std::string &err)
{
    std::vector<const char *> argv;
    std::vector<size_t> lens;
    for (const std::string &a : args)
        argv.push_back(a.data()), lens.push_back(a.size());
    redisReply *r = (redisReply *)redisCommandArgv(c, (int)argv.size(), argv.data(), lens.data());
    if (!r) {
        err = c->errstr;
        return false;
    }
    const bool ok = r->type != REDIS_REPLY_ERROR;
    out = r->str ? std::string(r->str, r->len) : std::string();
    if (!ok)
        err = out;
    freeReplyObject(r);
    return ok;
}

} // namespace

std::shared_ptr<Shared> memory_shared()
{
    return std::make_shared<Memory>();
}

std::shared_ptr<Shared> redis_shared(const RedisConfig &cfg, const std::string &ip, const std::string &prefix)
{
    return std::make_shared<Redis>(cfg, ip, "pond:" + prefix + ":");
}

bool check_redis(const RedisConfig &cfg, int wait_s, std::string &ip, std::string &err)
{
    const std::string where = cfg.host + ":" + std::to_string(cfg.port);
    for (const int64_t end = clock_ms() + wait_s * 1000LL;; std::this_thread::sleep_for(std::chrono::seconds(1))) {
        addrinfo hints{}, *found = nullptr;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(cfg.host.c_str(), nullptr, &hints, &found) != 0) {
            err = "redis: no address for " + cfg.host;
        } else {
            char text[INET6_ADDRSTRLEN] = "";
            const void *a = found->ai_family == AF_INET6 ? (const void *)&((sockaddr_in6 *)found->ai_addr)->sin6_addr
                                                        : (const void *)&((sockaddr_in *)found->ai_addr)->sin_addr;
            inet_ntop(found->ai_family, a, text, sizeof text);
            ip = text;
            freeaddrinfo(found);
            const timeval tv = {3, 0};
            redisContext *c = redisConnectWithTimeout(ip.c_str(), (int)cfg.port, tv);
            std::string out, why;
            bool ok = c && !c->err;
            if (!ok)
                why = c ? c->errstr : "cannot connect";
            if (ok && !cfg.password.empty())
                ok = command(c, cfg.username.empty() ? std::vector<std::string>{"AUTH", cfg.password}
                                                     : std::vector<std::string>{"AUTH", cfg.username, cfg.password},
                             out, why);
            if (ok)
                ok = command(c, {"SELECT", std::to_string(cfg.database)}, out, why);
            if (ok)
                ok = command(c, {"INFO", "server"}, out, why);
            if (c)
                redisFree(c);
            if (ok) {
                /* Valkey says redis_version:7.2.x too, for those who ask */
                const size_t at = out.find("redis_version:");
                int major = 0, minor = 0;
                if (at == std::string::npos || sscanf(out.c_str() + at + 14, "%d.%d", &major, &minor) != 2 ||
                    major < 6 || (major == 6 && minor < 2)) {
                    err = "redis: " + where + " is older than 6.2";
                    return false;
                }
                return true;
            }
            err = "redis: " + where + ": " + why;
        }
        if (clock_ms() >= end)
            return false;
    }
}

} // namespace pond
