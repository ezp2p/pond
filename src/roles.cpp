/* Roles (docs/design.md, "Roles"): operators and administrators, who run the Pond from the app. A role is offered from pondctl
 * and accepted by the member in their app; holding one opens the admin routes, and rank decides who may act on whom. Bans,
 * and the admin log of who did what, are here too. */

#include "pond.h"

#include "encoding.h"
#include "json.h"
#include "text.h"

#include <json/json.h>
#include <sstream>
#include <openssl/crypto.h>
#include <trantor/utils/Logger.h>
#include <drogon/orm/Exception.h>
#include <trantor/utils/Logger.h>

namespace pond {

using drogon::orm::DrogonDbException;
using drogon::orm::Result;

static Answer server_error(const DrogonDbException &e)
{
    LOG_ERROR << "database: " << e.base().what();
    return fail(500, "database");
}

/* What an admin action said, as an answer: done, or a 400 with the reason in words the app may show. */
static Answer outcome(const Outcome &o, int done = 204)
{
    if (o.empty())
        return {done, ""};
    return {400, "{\"error\":\"bad_request\",\"message\":" + jstr(o) + "}"};
}

const char *role_name(Role r)
{
    return r == Role::OPERATOR ? "operator" : r == Role::ADMINISTRATOR ? "administrator" : "member";
}

std::optional<Role> role_of_name(const std::string &s)
{
    if (s == "operator")
        return Role::OPERATOR;
    if (s == "administrator")
        return Role::ADMINISTRATOR;
    if (s == "member")
        return Role::MEMBER;
    return std::nullopt;
}

Task<Role> Service::role(std::string member)
{
    Result r = co_await db_->execSqlCoro("SELECT role FROM members WHERE id = ? AND left_ms IS NULL", member);
    co_return r.empty() ? Role::MEMBER : role_of_name(text(r[0][0])).value_or(Role::MEMBER);
}

Task<Answer> Service::unlock_state(std::string member)
{
    const char *state = "no";
    if (co_await role(member) == Role::OPERATOR) {
        const auto all = unlockers(data_dir_);
        const auto it = all.find(member);
        state = it == all.end() ? "no" : it->second ? "set" : "allowed";
    }
    co_return Answer{200, std::string("{\"unlock\":\"") + state + "\"}"};
}

Task<Answer> Service::unlock_key(std::string member, std::string key_hex)
{
    unsigned char kw[32];
    std::string err;
    if (!unhex(key_hex, kw, 32))
        co_return Answer{400, "{\"error\":\"bad_request\"}"};
    const bool may = co_await role(member) == Role::OPERATOR;
    const bool ok = may && set_unlocker(data_dir_, key_, member, kw, err);
    OPENSSL_cleanse(kw, sizeof kw);
    OPENSSL_cleanse(key_hex.data(), key_hex.size());
    if (!ok) {
        if (!err.empty() && err != "not allowed")
            LOG_ERROR << "a Puddle's unlock key was not kept: " << err;
        co_return Answer{409, "{\"error\":\"not_allowed\"}"};
    }
    LOG_INFO << member << "'s Puddle can now unlock this Pond";
    co_return Answer{204, ""};
}

Task<std::string> Service::offer_json(std::string member)
{
    Result r = co_await db_->execSqlCoro("SELECT id, role FROM role_offers WHERE member = ? AND created_ms > ? ORDER BY id DESC LIMIT 1",
                                         member, now_ms() - OFFER_KEEP_MS);
    if (r.empty())
        co_return "null"; /* if, not ?: (docs/design.md, "Coroutines") */
    co_return "{\"id\":" + std::to_string(num(r[0][0])) + ",\"role\":" + jstr(text(r[0][1])) + "}";
}

Task<> Service::log_admin(std::string by, std::string action, std::string target, std::string detail)
{
    try {
        co_await db_->execSqlCoro("INSERT INTO admin_log (by_who, action, target, detail, ts_ms) VALUES (?, ?, ?, ?, ?)", by, action,
                                  target, detail, now_ms());
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "admin log: " << e.base().what();
    }
    LOG_INFO << "admin: " << by << " " << action << " " << target << (detail.empty() ? "" : " (" + detail + ")");
}

/* ---- offers ---- */

Task<Outcome> Service::offer_role(std::string id, Role role)
{
    if (role == Role::MEMBER)
        co_return "offer operator or administrator";
    TxPtr tx;
    try {
        if (!co_await is_member(id))
            co_return "no member " + id;
        tx = co_await db_->newTransactionCoro();
        co_await tx->execSqlCoro("DELETE FROM role_offers WHERE member = ?", id);
        Result r = co_await tx->execSqlCoro("INSERT INTO role_offers (member, role, created_ms) VALUES (?, ?, ?)", id,
                                            std::string(role_name(role)), now_ms());
        std::string data = "{\"id\":" + std::to_string((int64_t)r.insertId()) + ",\"role\":" + jstr(role_name(role)) + "}";
        int64_t ev = co_await add_event(tx, "role_offer", data, id); /* for them alone */
        if (!co_await Committed(std::move(tx)))
            co_return "the database did not commit it";
        bump(ev);
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        co_return std::string("the database refused it: ") + e.base().what();
    }
    co_await log_admin("pondctl", "offer_role", id, role_name(role));
    co_return "";
}

Task<Answer> Service::answer_offer(std::string member, int64_t offer, bool accept)
{
    TxPtr tx;
    std::string role;
    try {
        tx = co_await db_->newTransactionCoro();
        Result r = co_await tx->execSqlCoro("SELECT role FROM role_offers WHERE id = ? AND member = ? AND created_ms > ? FOR UPDATE", offer,
                                            member, now_ms() - OFFER_KEEP_MS);
        if (r.empty()) {
            tx->rollback();
            co_return fail(404, "no_offer");
        }
        role = text(r[0][0]);
        co_await tx->execSqlCoro("DELETE FROM role_offers WHERE member = ?", member);
        int64_t ev = 0;
        if (accept) {
            co_await tx->execSqlCoro("UPDATE members SET role = ? WHERE id = ? AND left_ms IS NULL", role, member);
            std::string mj = co_await member_json_of(tx, member);
            co_await add_event(tx, "member", mj);
            ev = co_await add_event(tx, "channels", "{}", member); /* a rank sees every channel */
        }
        if (!co_await Committed(std::move(tx)))
            co_return fail(500, "database");
        bump(ev);
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        co_return server_error(e);
    }
    co_await log_admin(member, accept ? "accept_role" : "decline_role", member, role);
    std::string shown = role; /* no co_await inside a ?: (docs/design.md, "Coroutines") */
    if (!accept) {
        Role now = co_await this->role(member);
        shown = role_name(now);
    }
    co_return Answer{200, "{\"role\":" + jstr(shown) + "}"};
}

Task<Outcome> Service::set_role(std::string id, Role role, std::string by)
{
    TxPtr tx;
    try {
        tx = co_await db_->newTransactionCoro();
        Result r = co_await tx->execSqlCoro("UPDATE members SET role = ? WHERE id = ? AND left_ms IS NULL", std::string(role_name(role)), id);
        if (r.affectedRows() == 0) {
            tx->rollback();
            if (co_await is_member(id))
                co_return "";
            co_return "no member " + id;
        }
        co_await tx->execSqlCoro("DELETE FROM role_offers WHERE member = ?", id);
        std::string mj = co_await member_json_of(tx, id);
        co_await add_event(tx, "member", mj);
        int64_t ev = co_await add_event(tx, "channels", "{}", id); /* what they see may have changed */
        if (!co_await Committed(std::move(tx)))
            co_return "the database did not commit it";
        bump(ev);
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        co_return std::string("the database refused it: ") + e.base().what();
    }
    co_await log_admin(by, "set_role", id, role_name(role));
    co_return "";
}

/* ---- bans ---- */

Task<Outcome> Service::ban(std::string id, std::string reason, std::string by, int64_t until)
{
    std::string why;
    if (!clean_text(reason, BAN_REASON_MAX, false, why))
        co_return "a reason is at most " + std::to_string(BAN_REASON_MAX) + " characters";
    try {
        Result known = co_await db_->execSqlCoro("SELECT 1 FROM members WHERE id = ?", id);
        if (known.empty())
            co_return "no member " + id + " has ever joined";
        const std::optional<int64_t> ends = until ? std::optional<int64_t>(until) : std::nullopt;
        co_await db_->execSqlCoro("INSERT INTO bans (member, by_who, reason, ts_ms, until_ms) VALUES (?, ?, ?, ?, ?)"
                                  " ON DUPLICATE KEY UPDATE by_who = VALUES(by_who), reason = VALUES(reason), ts_ms = VALUES(ts_ms),"
                                  " until_ms = VALUES(until_ms)",
                                  id, by, why, now_ms(), ends);
    } catch (const DrogonDbException &e) {
        co_return std::string("the database refused it: ") + e.base().what();
    }
    Outcome o = co_await remove_member(id);
    if (o.empty())
        co_await log_admin(by, "ban", id, why);
    co_return o;
}

Task<Outcome> Service::unban(std::string id, std::string by)
{
    try {
        Result r = co_await db_->execSqlCoro("DELETE FROM bans WHERE member = ?", id);
        if (r.affectedRows() == 0)
            co_return id + " is not banned";
    } catch (const DrogonDbException &e) {
        co_return std::string("the database refused it: ") + e.base().what();
    }
    co_await log_admin(by, "unban", id, "");
    co_return "";
}

Task<std::string> Service::bans_export()
{
    Result r = co_await db_->execSqlCoro("SELECT member, reason, until_ms FROM bans WHERE until_ms IS NULL OR until_ms > ? ORDER BY ts_ms",
                                         now_ms());
    std::string out;
    for (const auto &row : r)
        out += "{\"member\":" + jstr(text(row[0])) + ",\"reason\":" + jstr(text(row[1])) +
               ",\"until\":" + (row[2].isNull() ? std::string("null") : std::to_string(num(row[2]))) + "}\n";
    co_return out;
}

Task<Outcome> Service::bans_import(std::string lines, std::string by, int &done)
{
    /* all read before any is applied, so a bad file changes nothing */
    struct Ban {
        std::string member, reason;
        int64_t until;
    };
    std::vector<Ban> bans;
    std::istringstream in(lines);
    std::string line;
    for (int n = 1; std::getline(in, line); n++) {
        if (line.find_first_not_of(" \t\r") == std::string::npos)
            continue;
        Json::Value v;
        std::istringstream one(line);
        std::string err, why;
        if (!Json::parseFromStream(Json::CharReaderBuilder(), one, &v, &err) || !v.isObject() || !v["member"].isString() ||
            !(v["reason"].isNull() || v["reason"].isString()) || !(v["until"].isNull() || v["until"].isInt64()))
            co_return "line " + std::to_string(n) + " is not a ban";
        Ban b{v["member"].asString(), v["reason"].isString() ? v["reason"].asString() : "", v["until"].isNull() ? 0 : v["until"].asInt64()};
        if (b.member.size() != 52 || b.member.find_first_not_of("abcdefghijklmnopqrstuvwxyz234567") != std::string::npos ||
            !clean_text(b.reason, BAN_REASON_MAX, false, why))
            co_return "line " + std::to_string(n) + " is not a ban";
        b.reason = why;
        bans.push_back(std::move(b));
    }
    done = 0;
    try {
        for (const auto &b : bans) {
            if (b.until && b.until <= now_ms())
                continue;
            const Powers p = co_await powers(b.member);
            if (p.rank == Role::OPERATOR)
                continue;
            const std::optional<int64_t> ends = b.until ? std::optional<int64_t>(b.until) : std::nullopt;
            co_await db_->execSqlCoro("INSERT INTO bans (member, by_who, reason, ts_ms, until_ms) VALUES (?, ?, ?, ?, ?)"
                                      " ON DUPLICATE KEY UPDATE reason = VALUES(reason), until_ms = VALUES(until_ms)",
                                      b.member, by, b.reason, now_ms(), ends);
            Outcome o = co_await remove_member(b.member);
            if (!o.empty())
                co_return o;
            done++;
        }
    } catch (const DrogonDbException &e) {
        co_return std::string("the database refused it: ") + e.base().what();
    }
    co_await log_admin(by, "ban_import", "", std::to_string(done));
    co_return "";
}

/* ---- from the app ---- */

Task<std::string> Service::may_act(std::string by, std::string target)
{
    if (by == target)
        co_return "not_yourself";
    const Powers b = co_await powers(by);
    const Powers t = co_await powers(target);
    /* nobody acts on an operator from the app, and only on a lower rank */
    if (t.rank == Role::OPERATOR || (b.ranked() && b.rank <= t.rank))
        co_return "outranked";
    /* a member whose roles let them, only on a member whose highest role is below theirs (docs/design.md, "Permissions") */
    if (!b.ranked() && (t.ranked() || b.top >= t.top))
        co_return "outranked";
    co_return "";
}

Task<Answer> Service::admin_pond(std::string by, std::optional<std::string> name, std::optional<std::string> description)
{
    if (!name && !description)
        co_return fail(400, "bad_request");
    try {
        std::string n;
        if (name)
            n = *name;
        else
            n = co_await setting("name");
        Outcome o = co_await set_name(n, description);
        if (o.empty())
            co_await log_admin(by, "set_name", "", n);
        co_return outcome(o);
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_channel_create(std::string by, std::string name, std::string topic, std::string kind, std::string voice_server)
{
    Outcome o = co_await channel_create(name, topic, kind, voice_server);
    if (o.empty()) {
        std::string detail = topic;
        if (kind == "voice")
            detail = topic.empty() ? std::string("voice") : "voice, " + topic;
        co_await log_admin(by, "channel_create", name, detail);
    }
    co_return outcome(o);
}

/* The name of live channel `id`, or "" */
static Task<std::string> channel_name_of(DbPtr db, int64_t id)
{
    Result r = co_await db->execSqlCoro("SELECT name FROM channels WHERE id = ? AND deleted = 0", id);
    if (r.empty())
        co_return "";
    co_return text(r[0][0]);
}

Task<Answer> Service::admin_channel_edit(std::string by, int64_t channel, std::optional<std::string> name, std::optional<std::string> topic,
                                         std::optional<std::string> voice_server)
{
    if (!name && !topic && !voice_server)
        co_return fail(400, "bad_request");
    try {
        std::string was = co_await channel_name_of(db_, channel);
        if (was.empty())
            co_return fail(404, "no_channel");
        if (voice_server) {
            Outcome o = co_await channel_voice(was, *voice_server);
            if (!o.empty())
                co_return outcome(o);
        }
        if (topic) {
            Outcome o = co_await channel_topic(was, *topic);
            if (!o.empty())
                co_return outcome(o);
        }
        if (name && *name != was) {
            Outcome o = co_await channel_rename(was, *name);
            if (!o.empty())
                co_return outcome(o);
        }
        std::string detail;
        if (name)
            detail = "name " + *name;
        if (name && topic)
            detail += ", ";
        if (topic)
            detail += "topic";
        if (voice_server)
            detail += (detail.empty() ? "" : ", ") + ("voice server " + (voice_server->empty() ? std::string("any") : *voice_server));
        co_await log_admin(by, "channel_edit", was, detail);
        co_return Answer{204, ""};
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_channel_delete(std::string by, int64_t channel)
{
    try {
        std::string was = co_await channel_name_of(db_, channel);
        if (was.empty())
            co_return fail(404, "no_channel");
        Outcome o = co_await channel_delete(was);
        if (o.empty())
            co_await log_admin(by, "channel_delete", was, "");
        co_return outcome(o);
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_remove(std::string by, std::string member, bool banning, std::string reason)
{
    try {
        std::string no = co_await may_act(by, member);
        if (!no.empty())
            co_return fail(409, no.c_str());
        if (banning) {
            auto banned = co_await ban(member, reason, by);
            co_return outcome(banned);
        }
        if (!co_await is_member(member))
            co_return fail(404, "no_member");
        Outcome o = co_await remove_member(member);
        if (o.empty())
            co_await log_admin(by, "remove", member, "");
        co_return outcome(o);
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_bans()
{
    try {
        Result r = co_await db_->execSqlCoro("SELECT b.member, b.by_who, b.reason, b.ts_ms, m.profile FROM bans b"
                                             " LEFT JOIN members m ON m.id = b.member WHERE b.until_ms IS NULL OR b.until_ms > ? ORDER BY b.ts_ms DESC",
                                             now_ms());
        std::string out = "{\"bans\":[";
        for (size_t i = 0; i < r.size(); i++)
            out += std::string(i ? "," : "") + "{\"member\":" + jstr(text(r[i][0])) + ",\"by\":" + jstr(text(r[i][1])) +
                   ",\"reason\":" + jstr(text(r[i][2])) + ",\"ts\":" + std::to_string(num(r[i][3])) +
                   ",\"profile\":" + (r[i][4].isNull() ? std::string("null") : text(r[i][4])) + "}";
        co_return Answer{200, out + "]}"};
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

/* ---- muting ---- */

int64_t Service::muted_until(const std::string &member)
{
    std::lock_guard<std::mutex> g(mu_);
    auto it = muted_.find(member);
    if (it == muted_.end() || (it->second != 0 && it->second <= now_ms()))
        return -1;
    return it->second;
}

/* `until`: 0 until unmuted, a time, or nullopt to unmute. Every member hears of it (a `member` event). */
Task<Outcome> Service::set_muted(std::string member, std::optional<int64_t> until)
{
    TxPtr tx;
    try {
        tx = co_await db_->newTransactionCoro();
        Result r = co_await tx->execSqlCoro("UPDATE members SET muted_until = ? WHERE id = ? AND left_ms IS NULL", until, member);
        if (r.affectedRows() == 0) {
            tx->rollback();
            if (!co_await is_member(member))
                co_return "no_member";
            co_return ""; /* as it was already */
        }
        std::string mj = co_await member_json_of(tx, member);
        int64_t ev = co_await add_event(tx, "member", mj);
        if (!co_await Committed(std::move(tx)))
            co_return "database";
        bump(ev);
    } catch (const DrogonDbException &e) {
        if (tx)
            tx->rollback();
        LOG_ERROR << "database: " << e.base().what();
        co_return "database";
    }
    std::lock_guard<std::mutex> g(mu_);
    if (until)
        muted_[member] = *until;
    else
        muted_.erase(member);
    co_return "";
}

Task<Answer> Service::admin_mute(std::string by, std::string member, int64_t until_ms)
{
    if (until_ms < 0 || (until_ms > 0 && (until_ms <= now_ms() || until_ms > now_ms() + INVITE_EXPIRY_MAX_MS)))
        co_return fail(400, "bad_request");
    try {
        std::string no = co_await may_act(by, member);
        if (!no.empty())
            co_return fail(409, no.c_str());
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
    Outcome o = co_await set_muted(member, until_ms);
    if (o == "no_member")
        co_return fail(404, "no_member");
    if (!o.empty())
        co_return fail(500, "database");
    co_await log_admin(by, "mute", member, until_ms ? "until " + std::to_string(until_ms) : std::string("until unmuted"));
    co_return Answer{204, ""};
}

Task<Answer> Service::admin_unmute(std::string by, std::string member)
{
    try {
        std::string no = co_await may_act(by, member);
        if (!no.empty())
            co_return fail(409, no.c_str());
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
    Outcome o = co_await set_muted(member, std::nullopt);
    if (o == "no_member")
        co_return fail(404, "no_member");
    if (!o.empty())
        co_return fail(500, "database");
    co_await log_admin(by, "unmute", member, "");
    co_return Answer{204, ""};
}

/* ---- invites ---- */

std::string Service::invite_link(const std::string &token) const
{
    std::string a = link_address;
    if (a.size() > 4 && a.compare(a.size() - 4, 4, ":443") == 0)
        a.resize(a.size() - 4);
    return "pond://" + a + "?invite=" + token + "&k=" + base32(key_.seal_pub, 32);
}

/* token, uses, max_uses, expires_ms, created_ms: as an Invite (api/pond.yaml) */
static std::string invite_json(const Service &s, const drogon::orm::Row &r)
{
    const std::string token = text(r[0]);
    return "{\"token\":" + jstr(token) + ",\"link\":" + jstr(s.invite_link(token)) + ",\"uses\":" + std::to_string(num(r[1])) +
           ",\"max_uses\":" + (r[2].isNull() ? std::string("null") : std::to_string(num(r[2]))) +
           ",\"expires\":" + (r[3].isNull() ? std::string("null") : std::to_string(num(r[3]))) + ",\"created\":" + std::to_string(num(r[4])) + "}";
}

static const char INVITE_COLS[] = "token, uses, max_uses, expires_ms, created_ms";

Task<Answer> Service::admin_invites()
{
    try {
        /* only those that can still be used: one used up, expired or revoked is no longer an invite */
        Result r = co_await db_->execSqlCoro(std::string("SELECT ") + INVITE_COLS + " FROM invites WHERE revoked = 0 AND (max_uses IS NULL OR uses < max_uses)"
                                                 " AND (expires_ms IS NULL OR expires_ms > ?) ORDER BY created_ms DESC LIMIT 500",
                                             now_ms());
        std::string out = "{\"invites\":[";
        for (size_t i = 0; i < r.size(); i++)
            out += (i ? "," : "") + invite_json(*this, r[i]);
        const std::string passphrase = co_await setting("join");
        co_return Answer{200, out + "],\"passphrase\":" + (passphrase.empty() ? "false" : "true") + "}"};
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_invite_create(std::string by, int max_uses, int64_t expires_ms)
{
    if (max_uses < 0 || max_uses > INVITE_USES_MAX || expires_ms < 0 || (expires_ms > 0 && (expires_ms <= now_ms() || expires_ms > now_ms() + INVITE_EXPIRY_MAX_MS)))
        co_return fail(400, "bad_request");
    auto token = std::make_shared<std::string>();
    Outcome o = co_await invite_create(max_uses, expires_ms, token);
    if (!o.empty())
        co_return outcome(o);
    try {
        Result r = co_await db_->execSqlCoro(std::string("SELECT ") + INVITE_COLS + " FROM invites WHERE token = ?", *token);
        if (r.empty())
            co_return fail(500, "database");
        std::string detail = (max_uses ? std::to_string(max_uses) + " uses" : std::string("no limit")) + (expires_ms ? ", expires" : "");
        co_await log_admin(by, "invite_create", token->substr(0, 6), detail);
        co_return Answer{200, invite_json(*this, r[0])};
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
}

Task<Answer> Service::admin_invite_revoke(std::string by, std::string token)
{
    try {
        Result r = co_await db_->execSqlCoro("UPDATE invites SET revoked = 1 WHERE token = ? AND revoked = 0", token);
        if (r.affectedRows() == 0)
            co_return fail(404, "no_invite");
    } catch (const DrogonDbException &e) {
        co_return server_error(e);
    }
    co_await log_admin(by, "invite_revoke", token.substr(0, 6), "");
    co_return Answer{204, ""};
}

Task<Answer> Service::admin_unban(std::string by, std::string member)
{
    Outcome o = co_await unban(member, by);
    if (o.empty())
        co_return Answer{204, ""};
    co_return fail(404, "no_ban");
}

} // namespace pond
