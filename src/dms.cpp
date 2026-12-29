/* Direct messages between members (docs/dms.md): the Pond relays letters, sealed from one member's Puddle to another's, and
 * keeps none of them. A letter goes to the recipient's Puddle on the request it holds open on the events, from memory, and is
 * never written to the events table; a recipient whose Puddle isn't following now is told about to its senders when it is
 * back (`dm_back`), and they send again. A letter's files are passed the same way, a piece at a time: the recipient asks,
 * the sender is told (`dm_want`) and sends that piece, and the Pond hands it over. All of it lives in pondd's memory, under
 * the Service's `shared_` (shared.h: this process's memory, or Redis when several pondds serve the Pond), and is gone with a
 * restart, which senders allow for by trying again. A request held here is here; anything for it from another pondd comes
 * as a message (heard). */

#include "pond.h"

#include "json.h"

#include <drogon/orm/Exception.h>
#include <trantor/utils/Logger.h>

namespace pond {

using drogon::orm::DrogonDbException;
using drogon::orm::Result;

namespace {

constexpr int64_t INBOX_KEEP_MS = 24LL * 3600 * 1000, AWAITING_KEEP_MS = 7 * INBOX_KEEP_MS, WROTE_KEEP_MS = 30 * INBOX_KEEP_MS;
constexpr int64_t PIECE_KEEP_MS = (int64_t)(DM_PIECE_WAIT_S * 1000) + 5000;

int64_t day_of(int64_t ms)
{
    return ms / (24LL * 3600 * 1000);
}

/* The key a piece is waited for under: who asks, who sends, the letter, the file and the piece. */
std::string piece_key(const std::string &to, const std::string &from, const std::string &letter, int n, const std::string &part)
{
    return to + "/" + from + "/" + letter + "/" + std::to_string(n) + "/" + part;
}

} // namespace

/* A request for a piece of a file, waiting for the sender's Puddle to send it. Whoever sets `done` first (the piece, or the
 * time running out) resumes it. */
struct Service::Piece {
    std::coroutine_handle<> h;
    std::atomic<bool> done{false};
    bool got = false;
    std::string bytes;
    void wake()
    {
        if (!done.exchange(true))
            h.resume();
    }
};

struct Service::PieceWait {
    std::shared_ptr<Piece> p;
    trantor::EventLoop *timers;
    double seconds;
    bool await_ready() { return p->done; }
    bool await_suspend(std::coroutine_handle<> h)
    {
        p->h = h;
        auto keep = p;
        timers->runAfter(seconds, [keep] { keep->wake(); });
        return true;
    }
    void await_resume() {}
};

void Service::share(std::shared_ptr<Shared> shared)
{
    shared_ = std::move(shared);
    shared_->on_message([this](const std::string &m) { heard(m); });
}

Task<bool> Service::send_limit(std::string member)
{
    const bool ok = co_await shared_->take("send", member, 20, 200);
    co_return ok;
}

Task<bool> Service::chunk_limit(std::string member)
{
    const bool ok = co_await shared_->take("chunk", member, 64, 50);
    co_return ok;
}

/* "inbox <member>": something is waiting for them. "piece <key>": the piece asked for under that key has come. */
void Service::heard(const std::string &message)
{
    const size_t at = message.find(' ');
    if (at == std::string::npos)
        return;
    const std::string what = message.substr(0, at), about = message.substr(at + 1);
    std::vector<std::shared_ptr<Waiter>> wake;
    std::shared_ptr<Piece> p;
    {
        std::lock_guard<std::mutex> g(mu_);
        if (what == "inbox" && open_.count(about)) {
            poked_.insert(about);
            std::erase_if(waiters_, [&](const std::shared_ptr<Waiter> &w) {
                if (w->done)
                    return true;
                if (w->member != about)
                    return false;
                wake.push_back(w);
                return true;
            });
        } else if (what == "piece") {
            auto it = pieces_.find(about);
            if (it != pieces_.end())
                p = it->second;
        }
    }
    for (auto &w : wake)
        w->wake();
    if (p)
        drogon::async_run([this, about, p]() -> Task<> { co_await piece_arrived(about, p); });
}

Task<> Service::piece_arrived(std::string key, std::shared_ptr<Piece> p)
{
    std::string bytes = co_await shared_->getdel("bytes:" + key);
    if (p->done || bytes.empty())
        co_return;
    p->bytes = std::move(bytes);
    p->got = true;
    p->wake();
}

Task<> Service::push(std::string member, std::string kind, std::string data)
{
    const std::string item = "{\"kind\":" + jstr(kind) + ",\"data\":" + data + "}";
    /* a Puddle that isn't taking them: the oldest go, and their senders try again */
    co_await shared_->push("inbox:" + member, item, DM_INBOX_MAX, INBOX_KEEP_MS);
    co_await shared_->publish("inbox " + member);
}

Task<> Service::following(std::string member, bool open)
{
    {
        std::lock_guard<std::mutex> g(mu_);
        if (open) {
            open_[member]++;
        } else if (--open_[member] <= 0) {
            open_.erase(member);
            poked_.erase(member);
        }
    }
    const int64_t now = now_ms();
    const bool was = co_await shared_->mark_present(member, now + DM_PRESENT_MS, now);
    if (!open || was)
        co_return;
    /* back: those who wanted to write to them try again now */
    const std::vector<std::string> senders = co_await shared_->take_set("awaiting:" + member);
    const std::string data = "{\"member\":" + jstr(member) + "}";
    for (const std::string &sender : senders)
        co_await push(sender, "dm_back", data);
}

Task<Answer> Service::typing(std::string member, int64_t channel)
{
    try {
        Result live = co_await db_->execSqlCoro("SELECT 1 FROM channels WHERE id = ? AND deleted = 0", channel);
        const int64_t may = co_await permissions_in(member, channel);
        if (live.empty() || !(may & VIEW_CHANNELS))
            co_return fail(404, "no_channel");
        if (!(may & SEND_MESSAGES) || muted_until(member) >= 0)
            co_return Answer{204, ""}; /* nobody is told, and there is nothing for the writer to do about it */
        const bool may_tell = co_await shared_->take("typing", member, 3, 500); /* one every two seconds on average, three at once */
        if (!may_tell)
            co_return Answer{204, ""};
        const std::vector<std::string> here = co_await shared_->everyone_present(now_ms());
        const std::string data = "{\"channel\":" + std::to_string(channel) + ",\"member\":" + jstr(member) + "}";
        for (const std::string &to : here) {
            if (to == member)
                continue;
            const int64_t theirs = co_await permissions_in(to, channel);
            if (theirs & VIEW_CHANNELS)
                co_await push(to, "typing", data);
        }
        co_return Answer{204, ""};
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "database: " << e.base().what();
        co_return Answer{500, "{\"error\":\"database\"}"};
    }
}

Task<std::vector<std::string>> Service::take_inbox(std::string member)
{
    {
        std::lock_guard<std::mutex> g(mu_);
        poked_.erase(member); /* before reading: what comes after this is heard of again */
    }
    std::vector<std::string> out = co_await shared_->take_all("inbox:" + member);
    co_return out;
}

bool Service::has_inbox_locked(const std::string &member) const
{
    return poked_.count(member) != 0;
}

Task<> Service::forget_dms(std::string member)
{
    co_await shared_->take_all("inbox:" + member);
    co_await shared_->take_set("awaiting:" + member);
}

Task<Service::DmSettings> Service::dm_settings()
{
    Result r = co_await db_->execSqlCoro("SELECT name, value FROM settings WHERE name IN ('dms', 'dms.files_max')");
    DmSettings s;
    for (const auto &row : r) {
        if (text(row[0]) == "dms")
            s.on = text(row[1]) != "off";
        else
            s.files_max = strtoll(text(row[1]).c_str(), nullptr, 10);
    }
    co_return s;
}

Task<Answer> Service::member_chain(std::string member)
{
    try {
        Result r = co_await db_->execSqlCoro("SELECT chain FROM members WHERE id = ? AND left_ms IS NULL", member);
        if (r.empty())
            co_return fail(404, "no_member");
        co_return Answer{200, "{\"id\":" + jstr(member) + ",\"chain\":" + jstr(text(r[0][0])) + "}"};
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "database: " << e.base().what();
        co_return fail(500, "database");
    }
}

/* Both are members now, and `to` takes direct messages: "" if so, else the error code. */
Task<std::string> Service::may_write(std::string from, std::string to)
{
    if (from == to)
        co_return "no_member";
    const DmSettings s = co_await dm_settings();
    if (!s.on)
        co_return "dms_off";
    Result r = co_await db_->execSqlCoro("SELECT id, dms FROM members WHERE id IN (?, ?) AND left_ms IS NULL", from, to);
    bool have_from = false, have_to = false, accepts = false;
    for (const auto &row : r) {
        if (text(row[0]) == from)
            have_from = true;
        if (text(row[0]) == to)
            have_to = true, accepts = num(row[1]) != 0;
    }
    if (!have_from || !have_to)
        co_return "no_member";
    if (!accepts)
        co_return "not_accepted";
    co_return "";
}

Task<Answer> Service::dm_send(std::string from, std::string to, std::string id, std::string kid, std::string enc, std::string sealed)
{
    try {
        const std::string why = co_await may_write(from, to);
        const int status = why == "no_member" ? 404 : 409;
        if (!why.empty())
            co_return fail(status, why.c_str());
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "database: " << e.base().what();
        co_return fail(500, "database");
    }
    const int64_t now = now_ms();
    const bool may_send = co_await shared_->take("dm", from, 10, 1000); /* one a second on average, ten at once */
    if (!may_send)
        co_return fail(429, "slow_down");
    /* someone new to them, who hasn't written to them first: at most DM_NEW_PER_DAY a day (docs/dms.md, "Limits") */
    const std::string theirs = co_await shared_->get("wrote:" + to + " " + from);
    if (theirs.empty()) {
        const std::string day = "new:" + std::to_string(day_of(now)) + ":" + from;
        const bool room = co_await shared_->add(day, to, DM_NEW_PER_DAY, 2 * INBOX_KEEP_MS);
        if (!room)
            co_return fail(429, "too_many_new");
    }
    co_await shared_->put("wrote:" + from + " " + to, "1", WROTE_KEEP_MS);
    const bool relayed = co_await shared_->present(to, now);
    if (relayed)
        co_await push(to, "dm",
                      "{\"id\":" + jstr(id) + ",\"from\":" + jstr(from) + ",\"kid\":" + jstr(kid) + ",\"enc\":" + jstr(enc) +
                          ",\"sealed\":" + jstr(sealed) + ",\"ts\":" + std::to_string(now) + "}");
    else
        co_await shared_->add("awaiting:" + to, from, DM_AWAITING_MAX, AWAITING_KEEP_MS);
    const std::string said = relayed ? "true" : "false";
    co_return Answer{200, "{\"id\":" + jstr(id) + ",\"relayed\":" + said + "}"};
}

Task<Answer> Service::dm_accept(std::string member, bool accept)
{
    TxPtr tx;
    try {
        tx = co_await db_->newTransactionCoro();
        const int value = accept ? 1 : 0;
        Result r = co_await tx->execSqlCoro("UPDATE members SET dms = ? WHERE id = ? AND left_ms IS NULL", value, member);
        int64_t ev = 0;
        if (r.affectedRows()) { /* everyone's app then offers Message to them, or doesn't */
            const std::string mj = co_await member_json_of(tx, member);
            ev = co_await add_event(tx, "member", mj);
        }
        if (!co_await Committed(std::move(tx)))
            co_return fail(500, "database");
        bump(ev);
        const std::string said = accept ? "true" : "false";
        co_return Answer{200, "{\"accept\":" + said + "}"};
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        LOG_ERROR << "database: " << e.base().what();
        co_return fail(500, "database");
    }
}

/* A piece is "hashes" (the file's chunk hashes) or a chunk's number; `n` the file's place in the letter. */
static bool part_ok(const std::string &part, int64_t files_max)
{
    if (part == "hashes")
        return true;
    if (part.empty() || part.size() > 9 || (part[0] == '0' && part.size() > 1))
        return false;
    for (char c : part)
        if (c < '0' || c > '9')
            return false;
    return strtoll(part.c_str(), nullptr, 10) * (int64_t)DM_CHUNK < files_max;
}

Task<Answer> Service::dm_piece_get(std::string to, std::string from, std::string letter, int n, std::string part)
{
    try {
        const DmSettings s = co_await dm_settings();
        if (s.files_max <= 0)
            co_return fail(409, "files_off");
        if (!part_ok(part, s.files_max))
            co_return fail(400, "bad_part");
        /* the sender must still be one who may write to them */
        const std::string why = co_await may_write(from, to);
        const int status = why == "no_member" ? 404 : 409;
        if (!why.empty())
            co_return fail(status, why.c_str());
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "database: " << e.base().what();
        co_return fail(500, "database");
    }
    const bool may_ask = co_await shared_->take("piece", to, 64, 50);
    if (!may_ask)
        co_return fail(429, "slow_down");
    auto p = std::make_shared<Piece>();
    const std::string key = piece_key(to, from, letter, n, part);
    {
        std::lock_guard<std::mutex> g(mu_);
        if (pieces_.size() >= DM_PIECES_MAX || pieces_.count(key))
            co_return fail(429, "slow_down");
        pieces_[key] = p;
    }
    std::string refused;
    const bool there = co_await shared_->present(from, now_ms());
    if (!there) {
        refused = "away"; /* their Puddle isn't following: ask again once it writes */
    } else {
        const bool first = co_await shared_->claim("piece:" + key, "1", PIECE_KEEP_MS); /* asked for once, across pondds */
        if (!first)
            refused = "slow_down";
    }
    if (refused.empty()) {
        co_await push(from, "dm_want",
                      "{\"to\":" + jstr(to) + ",\"letter\":" + jstr(letter) + ",\"file\":" + std::to_string(n) + ",\"part\":" + jstr(part) + "}");
        if (timers_)
            co_await PieceWait{p, timers_, DM_PIECE_WAIT_S};
        co_await shared_->getdel("piece:" + key);
    }
    {
        std::lock_guard<std::mutex> g(mu_);
        auto it = pieces_.find(key);
        if (it != pieces_.end() && it->second == p)
            pieces_.erase(it);
    }
    if (!refused.empty()) {
        const int status = refused == "away" ? 409 : 429;
        co_return fail(status, refused.c_str());
    }
    if (!p->got)
        co_return fail(409, "away");
    co_return Answer{200, std::move(p->bytes), true};
}

Task<Answer> Service::dm_piece_put(std::string from, std::string to, std::string letter, int n, std::string part, std::string bytes)
{
    const std::string key = piece_key(to, from, letter, n, part);
    const std::string asked = co_await shared_->getdel("piece:" + key);
    if (asked.empty())
        co_return fail(404, "not_asked"); /* nobody waits for it (any more) */
    co_await shared_->put("bytes:" + key, std::move(bytes), PIECE_KEEP_MS);
    co_await shared_->publish("piece " + key);
    co_return Answer{204, ""};
}

Task<Outcome> Service::set_dms(std::optional<bool> on, std::optional<int64_t> files_max)
{
    if (files_max && (*files_max < 0 || *files_max > DM_FILES_HARD_MAX))
        co_return "the largest file in a direct message is at most " + std::to_string(DM_FILES_HARD_MAX >> 20) + " MiB";
    TxPtr tx;
    try {
        tx = co_await db_->newTransactionCoro();
        if (on)
        {
            const std::string value = *on ? "on" : "off";
            co_await tx->execSqlCoro("REPLACE INTO settings (name, value) VALUES ('dms', ?)", value);
        }
        if (files_max)
            co_await tx->execSqlCoro("REPLACE INTO settings (name, value) VALUES ('dms.files_max', ?)", std::to_string(*files_max));
        std::string pj = co_await pond_json(tx); /* one co_await per statement (docs/design.md, "Coroutines") */
        int64_t ev = co_await add_event(tx, "pond", pj);
        if (!co_await Committed(std::move(tx)))
            co_return "the database did not commit it";
        bump(ev);
        co_return "";
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        co_return std::string("database: ") + e.base().what();
    }
}

} // namespace pond
