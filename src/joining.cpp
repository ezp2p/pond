/* Joining with a passphrase (the Puddle Protocol, spec/15; the same exchange a Pool's admin serves). Someone with the Pond's
 * address and a passphrase, or a code good once, is given an invite; anyone else gets the same 404 as for a path that does
 * not exist. SPAKE2 (libpuddle-proto) does it: nothing sent can be tried against a dictionary, and each go is one guess.
 *
 * The passphrase and codes are rows in `settings`, `join` and `join_code:<id>`, holding the number SPAKE2 takes, not the
 * text. */

#include "pond.h"

#include "encoding.h"
#include "json.h"

#include <drogon/orm/Exception.h>
#include <openssl/crypto.h>
#include <puddle_proto.h>
#include <trantor/utils/Logger.h>

#include <cstring>

namespace pond {

using drogon::orm::DrogonDbException;
using drogon::orm::Result;

namespace {

constexpr int64_t ATTEMPT_MS = 60000, CODE_MS = 7LL * 24 * 3600 * 1000, INVITE_MS = 24LL * 3600 * 1000;
constexpr size_t OFFERS = 16; /* passphrases one go is tried against: an impostor could make as many guesses of the caller's */
constexpr size_t PASSPHRASE_MAX = 600;
const char ALPHABET[] = "0123456789abcdefghjkmnpqrstvwxyz";

std::string code_hint(const std::string &p)
{
    if (p.size() != 14)
        return "";
    for (size_t i = 0; i < p.size(); i++)
        if (i == 4 || i == 9 ? p[i] != '-' : !p[i] || !strchr(ALPHABET, p[i]))
            return "";
    return p.substr(0, 4);
}

std::string new_code()
{
    unsigned char r[12];
    if (!random_bytes(r, sizeof r))
        return "";
    std::string out;
    for (size_t i = 0; i < sizeof r; i++) {
        if (i && i % 4 == 0)
            out += '-';
        out += ALPHABET[r[i] & 31];
    }
    return out;
}

/* the row's value: {"w", "hint", "expires"} */
std::string record(const std::string &passphrase, int64_t expires)
{
    unsigned char w[32];
    if (pp_pake_password(passphrase.c_str(), w) != 0)
        return "";
    std::string out = "{\"w\":\"" + hex(w, sizeof w) + "\",\"hint\":" + jstr(code_hint(passphrase)) + ",\"expires\":" +
                      std::to_string(expires) + "}";
    OPENSSL_cleanse(w, sizeof w);
    return out;
}

Answer nothing()
{
    return {UNKNOWN, ""};
}

Outcome refused(const DrogonDbException &e)
{
    LOG_ERROR << "database: " << e.base().what();
    return "the database refused that";
}

} // namespace

Task<Answer> Service::join_start(std::string body)
{
    Json::Value json;
    std::string pa_hex, hint;
    unsigned char pa[PP_PAKE_SHARE_LEN];
    if (!parse_object(body, json) || !get_string(json, "pa", pa_hex) || !get_string(json, "hint", hint) ||
        !unhex(pa_hex, pa, sizeof pa))
        co_return nothing();
    const int64_t now = now_ms();
    try {
        Result r = co_await db_->execSqlCoro("SELECT name, value FROM settings WHERE name = 'join' OR name LIKE 'join\\_code:%' ORDER BY name DESC");
        Attempt a;
        std::string shares;
        /* names sort the codes before the passphrase, so the code meant is offered even when there is much else */
        for (size_t i = 0; i < r.size() && a.offers.size() < OFFERS; i++) {
            const std::string name = r[i][0].as<std::string>(), value = r[i][1].as<std::string>();
            Json::Value rec;
            std::string w_hex, row_hint;
            unsigned char w[32], y[32], pb[PP_PAKE_SHARE_LEN];
            if (!parse_object(value, rec) || !get_string(rec, "w", w_hex) || !get_string(rec, "hint", row_hint) ||
                !rec["expires"].isInt64() || !unhex(w_hex, w, sizeof w))
                continue;
            const int64_t expires = rec["expires"].asInt64();
            if (expires && expires < now) {
                co_await db_->execSqlCoro("DELETE FROM settings WHERE name = ?", name);
                continue;
            }
            if (name != "join" && row_hint != hint)
                continue;
            pp_pake_keys k;
            if (pp_pake_scalar(y) != 0 || pp_pake_share(1, w, y, pb) != 0 ||
                pp_pake_finish(1, w, y, pb, pa, PP_JOIN_ID_CLIENT, PP_JOIN_ID_SERVER, &k) != 0)
                co_return nothing();
            OPENSSL_cleanse(y, sizeof y);
            OPENSSL_cleanse(w, sizeof w);
            Offer o;
            o.name = name;
            memcpy(o.ca, k.ca, sizeof o.ca);
            memcpy(o.cb, k.cb, sizeof o.cb);
            memcpy(o.ke, k.ke, sizeof o.ke);
            a.offers.push_back(o);
            shares += (shares.empty() ? "\"" : ",\"") + hex(pb, sizeof pb) + "\"";
        }
        unsigned char id[16];
        if (a.offers.empty() || !random_bytes(id, sizeof id))
            co_return nothing();
        const std::string s = hex(id, sizeof id);
        std::string kept;
        for (const Offer &o : a.offers)
            kept += (kept.empty() ? "" : ",") + ("{\"name\":" + jstr(o.name) + ",\"ca\":\"" + hex(o.ca, sizeof o.ca) + "\",\"cb\":\"" +
                                                 hex(o.cb, sizeof o.cb) + "\",\"ke\":\"" + hex(o.ke, sizeof o.ke) + "\"}");
        co_await shared_->put("join:" + s, "{\"offers\":[" + kept + "]}", ATTEMPT_MS);
        co_return Answer{200, "{\"s\":\"" + s + "\",\"offers\":[" + shares + "]}"};
    } catch (const DrogonDbException &e) {
        LOG_ERROR << "database: " << e.base().what();
        co_return nothing();
    }
}

Task<Answer> Service::join_finish(std::string body)
{
    Json::Value json;
    std::string s;
    if (!parse_object(body, json) || !get_string(json, "s", s) || !json["proofs"].isArray())
        co_return nothing();
    Attempt a;
    const std::string kept = co_await shared_->getdel("join:" + s); /* one go each, right or wrong */
    Json::Value was;
    if (kept.empty() || !parse_object(kept, was))
        co_return nothing();
    for (const Json::Value &v : was["offers"]) {
        Offer o;
        o.name = v["name"].asString();
        if (!unhex(v["ca"].asString(), o.ca, sizeof o.ca) || !unhex(v["cb"].asString(), o.cb, sizeof o.cb) ||
            !unhex(v["ke"].asString(), o.ke, sizeof o.ke))
            co_return nothing();
        a.offers.push_back(o);
    }
    const Json::Value &proofs = json["proofs"];
    for (size_t i = 0; i < a.offers.size() && i < proofs.size(); i++) {
        const Offer &o = a.offers[i];
        unsigned char ca[32];
        if (!proofs[(Json::ArrayIndex)i].isString() || !unhex(proofs[(Json::ArrayIndex)i].asString(), ca, sizeof ca) ||
            CRYPTO_memcmp(ca, o.ca, sizeof ca) != 0)
            continue;
        try {
            if (o.name != "join") { /* a code: whoever takes its row is the one it lets in */
                Result gone = co_await db_->execSqlCoro("DELETE FROM settings WHERE name = ?", o.name);
                if (!gone.affectedRows())
                    co_return nothing();
            }
        } catch (const DrogonDbException &e) {
            LOG_ERROR << "database: " << e.base().what();
            co_return nothing();
        }
        /* for one person, today */
        auto token = std::make_shared<std::string>();
        const Outcome made = co_await invite_create(1, now_ms() + INVITE_MS, token);
        if (!made.empty())
            co_return nothing();
        const std::string link = invite_link(*token);
        std::string sealed(link.size() + 16, '\0');
        if (pp_pake_seal(o.ke, link.data(), link.size(), (unsigned char *)sealed.data()) != 0)
            co_return nothing();
        co_return Answer{200, "{\"offer\":" + std::to_string(i) + ",\"cb\":\"" + hex(o.cb, sizeof o.cb) + "\",\"invite\":\"" +
                                  hex((const unsigned char *)sealed.data(), sealed.size()) + "\"}"};
    }
    co_return nothing();
}

Task<Outcome> Service::passphrase_set(std::string passphrase)
{
    try {
        if (passphrase.empty()) { /* and the codes not yet used */
            co_await db_->execSqlCoro("DELETE FROM settings WHERE name = 'join' OR name LIKE 'join\\_code:%'");
            co_return "";
        }
        if (passphrase.size() > PASSPHRASE_MAX)
            co_return "that passphrase is too long";
        const std::string value = record(passphrase, 0);
        if (value.empty())
            co_return "cannot take that passphrase";
        co_await db_->execSqlCoro("REPLACE INTO settings (name, value) VALUES ('join', ?)", value);
        co_return "";
    } catch (const DrogonDbException &e) {
        co_return refused(e);
    }
}

Task<Outcome> Service::passphrase_code(std::shared_ptr<std::string> code)
{
    *code = new_code();
    unsigned char id[8];
    const std::string value = code->empty() ? "" : record(*code, now_ms() + CODE_MS);
    if (value.empty() || !random_bytes(id, sizeof id))
        co_return "cannot make a code";
    try {
        co_await db_->execSqlCoro("INSERT INTO settings (name, value) VALUES (?, ?)", "join_code:" + hex(id, sizeof id), value);
        co_return "";
    } catch (const DrogonDbException &e) {
        co_return refused(e);
    }
}

Task<Answer> Service::admin_passphrase(std::string by, std::optional<std::string> passphrase)
{
    Answer done{204, ""};
    Outcome o;
    if (passphrase) {
        o = co_await passphrase_set(*passphrase);
    } else {
        auto code = std::make_shared<std::string>();
        o = co_await passphrase_code(code);
        done = Answer{200, "{\"code\":" + jstr(*code) + "}"};
    }
    if (!o.empty())
        co_return fail(400, "bad_request");
    co_await log_admin(by, !passphrase ? "join_code" : passphrase->empty() ? "passphrase_removed" : "passphrase_set", "", "");
    co_return done;
}

} // namespace pond
