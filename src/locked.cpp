#include "locked.h"

#include "encoding.h"
#include "json.h"
#include "routes.h"

#include <puddle_proto.h>

#include <drogon/orm/Exception.h>
#include <openssl/crypto.h>
#include <trantor/utils/Logger.h>

#include <cstring>

namespace pond {

using drogon::HttpResponse;
using drogon::HttpResponsePtr;

Locked::Locked(std::string data_dir, DbPtr db, std::function<void(PondKey)> opened)
    : data_dir_(std::move(data_dir)), db_(std::move(db)), opened_(std::move(opened))
{
}

Locked::~Locked()
{
    OPENSSL_cleanse(esk_, sizeof esk_);
}

bool Locked::start(std::string &err)
{
    unsigned char epk[32], upub[32];
    char sig[PP_UNLOCK_SIG_LEN + 1];
    if (!read_locked(data_dir_, key_, err))
        return false;
    if (!random_bytes(esk_, 32) || pp_x25519_public(esk_, epk) != 0 || pp_ed25519_public(key_.unlock_seed, upub) != 0 ||
        pp_unlock_offer_sign(key_.unlock_seed, key_.id.c_str(), key_.kid.c_str(), epk, sig) != 0) {
        err = "cannot make a key to be unlocked with";
        return false;
    }
    offer_ = "{\"v\":1,\"kid\":" + jstr(key_.kid) + ",\"key\":" + jstr(hex(epk, 32)) + ",\"sig\":" + jstr(sig) + ",\"unlock_key\":" +
             jstr(hex(upub, 32)) + ",\"cert\":" + jstr(key_.cert) + ",\"pond_key\":" + jstr(hex(key_.pub, 32)) + ",\"keys\":" + jstr(key_.chain) + "}";
    return true;
}

bool Locked::open(std::string_view body, PondKey &out) const
{
    Json::Value j;
    std::string enc_hex, sealed_hex, err;
    unsigned char enc[32], ct[32 + PP_SEAL_TAG_LEN], kw[32];
    Unlock u;
    if (!parse_object(body, j) || !get_string(j, "kind", u.kind) || u.kind.size() > 32 || !get_string(j, "enc", enc_hex) ||
        !get_string(j, "sealed", sealed_hex) || !unhex(enc_hex, enc, sizeof enc) || !unhex(sealed_hex, ct, sizeof ct) ||
        pp_unlock_open(esk_, key_.kid.c_str(), u.kind.c_str(), enc, ct, kw) != 0)
        return false;
    u.kw.assign((const char *)kw, 32);
    OPENSSL_cleanse(kw, sizeof kw);
    bool ok = load_key(data_dir_, out, err, u);
    OPENSSL_cleanse(u.kw.data(), u.kw.size());
    return ok;
}

drogon::Task<HttpResponsePtr> Locked::handle(drogon::HttpRequestPtr req)
{
    if (req->getOriginalPath() != "/unlock/v1" || req->query() != "id=" + key_.id)
        co_return Routes::not_found();
    if (req->method() == drogon::Get) {
        auto r = HttpResponse::newHttpResponse();
        r->setContentTypeCode(drogon::CT_APPLICATION_JSON);
        r->setBody(offer_);
        co_return r;
    }
    PondKey key;
    if (req->method() != drogon::Post || req->body().size() > 1024 || !open(req->body(), key))
        co_return Routes::not_found();
    if (!key.opened_by.empty()) { /* an operator's Puddle: still an operator? */
        bool may = false;
        try {
            auto r = co_await db_->execSqlCoro("SELECT 1 FROM members WHERE id = ? AND role = 'operator' AND left_ms IS NULL", key.opened_by);
            may = !r.empty();
        } catch (const drogon::orm::DrogonDbException &e) {
            LOG_ERROR << "database: " << e.base().what();
        }
        if (!may)
            co_return Routes::not_found();
    }
    if (!done_.exchange(true)) {
        LOG_INFO << "unlocked" << (key.opened_by.empty() ? std::string() : " by " + key.opened_by);
        opened_(std::move(key));
    }
    auto r = HttpResponse::newHttpResponse();
    r->setStatusCode(drogon::k204NoContent);
    co_return r;
}

std::string unlock_body(const LockedKey &key, std::string_view offer, const std::string &kind, const std::string &kw)
{
    Json::Value j;
    std::string kid, epk_hex, sig;
    unsigned char epk[32], upub[32], enc[32], ct[32 + PP_SEAL_TAG_LEN];
    if (kw.size() != 32 || !parse_object(offer, j) || !get_string(j, "kid", kid) || kid != key.kid || !get_string(j, "key", epk_hex) ||
        !unhex(epk_hex, epk, 32) || !get_string(j, "sig", sig) || pp_ed25519_public(key.unlock_seed, upub) != 0 ||
        pp_unlock_offer_verify(upub, key.id.c_str(), kid.c_str(), epk, sig.c_str()) != 1 ||
        pp_unlock_seal(epk, kid.c_str(), kind.c_str(), (const unsigned char *)kw.data(), nullptr, enc, ct) != 0)
        return "";
    return "{\"kind\":" + jstr(kind) + ",\"enc\":" + jstr(hex(enc, 32)) + ",\"sealed\":" + jstr(hex(ct, sizeof ct)) + "}";
}

} // namespace pond
