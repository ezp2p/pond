/* pondctl: the Pond admin's tool (docs/design.md, "pondctl"). It works on the database and data folder pondd uses, so it runs
 * beside it on the same machine; pondd notices its changes within half a second. */

#include "qr.h"
#include "config.h"
#include "db.h"
#include "encoding.h"
#include "key.h"
#include "locked.h"
#include "pond.h"
#include "tls.h"

#include <drogon/HttpClient.h>
#include <drogon/orm/Exception.h>
#include <trantor/net/EventLoopThread.h>
#include <trantor/utils/Logger.h>

#include <cstdio>
#include <cstdlib>
#include "voice.h"

#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <termios.h>
#include <unistd.h>
#include <string>
#include <vector>

using namespace pond;
using drogon::sync_wait;
using drogon::orm::Result;

static const char USAGE[] =
    "usage: pondctl [-c pond.yaml] <command>\n"
    "\n"
    "  init <name>                          make the key and the database tables, and name the Pond\n"
    "  key                                  whether pond.key is wrapped, and the Pond's id\n"
    "  key wrap [--secret-file <file>] [--passphrase]   keep pond.key wrapped for a container secret and/or a passphrase\n"
    "  key unwrap                           keep pond.key as a plain hex line again\n"
    "    the key stays the same either way: the Pond is the same Pond. Unlocking it to rewrap: as pondd does\n"
    "  key allow <member>                   let an operator's Puddle unlock this Pond when pondd starts locked; they then turn it on\n"
    "                                       in their app. <member> is a user id, or part of a display name\n"
    "  key disallow <member>                take that away\n"
    "  unlock                               unlock a pondd that started locked, with the secret or passphrase\n"
    "  key backup                           make the backup key, and show it once: replacing the Pond's key needs it\n"
    "  key code                             the check code, for a member whose Puddle says this Pond can't prove itself\n"
    "  key replace                          a new key for this Pond (the same Pond), and a new backup key; asks for the backup key\n"
    "  info                                 the Pond's id, link address, certificate and counts\n"
    "  name <name> [--description <text>]\n"
    "  icon <picture file>|off             the Pond's icon: a PNG, JPEG, GIF or WebP of at most 1 MiB\n"
    "  channel create <name> [--voice] [--topic <text>] [--server <choice>]   --voice: a voice channel (docs/voice.md)\n"
    "  channel server <name> <choice>                which voice servers it may use: any, a country (AU), a state (AU-WA),\n"
    "                                                pond (this Pond itself) or a voice server's id\n"
    "  voice add <link> | list | remove <id>         voice servers: other pondds that carry this Pond's voice\n"
    "  channel list\n"
    "  channel rename <name> <new name>\n"
    "  channel topic <name> <text>\n"
    "  channel delete <name>\n"
    "  invite create [--uses N] [--expires 7d|24h|90m|YYYY-MM-DD]\n"
    "  invite list\n"
    "  invite revoke <token>\n"
    "  invite passphrase <words...> | --remove                join with the address and this passphrase\n"
    "  invite code                                            a code that lets one person join, for a week\n"
    "  member list\n"
    "  member offer <member> operator|administrator [--yes]   offer a role; they accept it in their app\n"
    "  member role <member> member|administrator              take a role away (or lower it) at once\n"
    "  member remove <member>\n"
    "  member ban <member> [--reason <text>] [--for 7d]       remove them, and refuse them if they join again (--for: until then,\n"
    "                                                         like an invite's --expires; without it, until unbanned)\n"
    "  member unban <user id>\n"
    "  member bans\n"
    "  member bans export                                     the bans in force, one a line, to keep or give another Pond\n"
    "  member bans import <file>|-                            apply such a list\n"
    "  log [N]                                                the last N admin actions (20)\n"
    "  message show <id>                    a message, with every text it had, and where its files are\n"
    "  message delete <id>                  take it out of the channel; it stays in the message log\n"
    "  message purge <id> [--yes]           erase it for good, and its files that nothing else carries\n"
    "    <member> is a user id, or part of a member's display name\n"
    "  files                                the largest file members may send, and the room files take\n"
    "  files max-size <size>|off            e.g. 25M, 1G, 500K; off stops members sending files\n"
    "  files total <size>|off               the room all files may take; past it the oldest go (their messages stay)\n"
    "  files types allow|deny <list>        which files members may send: .pdf,image/*,video/mp4 (\"files types any\" for all)\n"
    "  dms                                  whether members may write to each other here, and the largest file\n"
    "  dms on|off                           direct messages between members (relayed, never kept)\n"
    "  dms files max-size <size>|off        the largest file a direct message may carry\n";

static int usage()
{
    fputs(USAGE, stderr);
    return 2;
}

static int die(const std::string &why)
{
    fprintf(stderr, "pondctl: %s\n", why.c_str());
    return 1;
}

/* "7d", "24h", "90m", or a date (the end of that day, UTC). 0 if it is none of those. */
static int64_t parse_expiry(const std::string &s)
{
    char unit = s.empty() ? 0 : s.back();
    if (unit == 'd' || unit == 'h' || unit == 'm') {
        char *end = nullptr;
        long n = strtol(s.c_str(), &end, 10);
        if (n <= 0 || end != s.c_str() + s.size() - 1)
            return 0;
        int64_t per = unit == 'd' ? 86400000LL : unit == 'h' ? 3600000LL : 60000LL;
        return now_ms() + n * per;
    }
    struct tm tm = {};
    if (s.size() != 10 || !strptime(s.c_str(), "%Y-%m-%d", &tm))
        return 0;
    tm.tm_hour = 23, tm.tm_min = 59, tm.tm_sec = 59;
    time_t t = timegm(&tm);
    return t > 0 ? (int64_t)t * 1000 : 0;
}

/* "25M", "1G", "500K", "1048576", or "off" (0). -1 if it is none of those. */
static int64_t parse_size(const std::string &s)
{
    if (s == "off")
        return 0;
    char *end = nullptr;
    double n = strtod(s.c_str(), &end);
    if (end == s.c_str() || n < 0)
        return -1;
    std::string unit = end;
    for (auto &c : unit)
        c = (char)toupper((unsigned char)c);
    if (unit.size() == 2 && unit[1] == 'B')
        unit.resize(1);
    int64_t per = unit.empty() || unit == "B" ? 1 : unit == "K" ? 1 << 10 : unit == "M" ? 1 << 20 : unit == "G" ? 1 << 30 : -1;
    return per < 0 ? -1 : (int64_t)(n * per);
}

static std::string size_text(int64_t b)
{
    char buf[32];
    if (b >= 1 << 30)
        snprintf(buf, sizeof buf, "%.1f GiB", b / 1073741824.0);
    else if (b >= 1 << 20)
        snprintf(buf, sizeof buf, "%.1f MiB", b / 1048576.0);
    else
        snprintf(buf, sizeof buf, "%lld KiB", (long long)(b >> 10));
    return buf;
}

static std::string when(int64_t ms)
{
    time_t t = (time_t)(ms / 1000);
    char buf[32];
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", gmtime(&t));
    return buf;
}

/* `--name value` options after the positional words; false if one is unknown or has no value. */
static bool options(std::vector<std::string> &args, std::vector<std::pair<std::string, std::string *>> known)
{
    std::vector<std::string> rest;
    for (size_t i = 0; i < args.size(); i++) {
        if (args[i].rfind("--", 0) != 0) {
            rest.push_back(args[i]);
            continue;
        }
        bool found = false;
        for (auto &[name, out] : known)
            if (args[i] == name && i + 1 < args.size()) {
                *out = args[++i];
                found = true;
            }
        if (!found)
            return false;
    }
    args = rest;
    return true;
}

static int run(const Config &cfg, Service &svc, const DbPtr &db, const PondKey &key, const std::string &cmd, const std::string &sub,
               std::vector<std::string> &args);

/* A current member: `who` is their user id, or part of their display name (any case) that only one member's has. Their id, display
 * name, role and when they joined; false with the reason in `why`. */
struct Who {
    std::string id, name, role;
    int64_t joined = 0;
};
static bool find_member(const DbPtr &db, const std::string &who, Who &out, std::string &why)
{
    Result r = db->execSqlSync("SELECT id, COALESCE(JSON_VALUE(profile, '$.display_name'), ''), role, joined_ms FROM members"
                               " WHERE left_ms IS NULL AND (id = ? OR LOWER(JSON_VALUE(profile, '$.display_name')) LIKE CONCAT('%', LOWER(?), '%'))",
                               who, who);
    for (const auto &row : r)
        if (text(row[0]) == who) /* an exact id wins */
            r = db->execSqlSync("SELECT id, COALESCE(JSON_VALUE(profile, '$.display_name'), ''), role, joined_ms FROM members WHERE id = ?", who);
    if (r.size() != 1) {
        why = r.empty() ? "no member is " + who : std::to_string(r.size()) + " members match " + who + "; give their user id (pondctl member list)";
        return false;
    }
    out = {text(r[0][0]), text(r[0][1]), text(r[0][2]), num(r[0][3])};
    return true;
}

/* Ask on the terminal; only "y" or "yes" is a yes. */
static bool confirm(const std::string &question)
{
    printf("%s [y/N] ", question.c_str());
    fflush(stdout);
    char line[16] = "";
    if (!fgets(line, sizeof line, stdin))
        return false;
    return !strcmp(line, "y\n") || !strcmp(line, "yes\n") || !strcmp(line, "Y\n");
}

/* what the terminal types, not shown */
static std::string read_hidden(const char *prompt)
{
    fputs(prompt, stderr);
    struct termios was, quiet;
    bool tty = tcgetattr(0, &was) == 0;
    if (tty) {
        quiet = was;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(0, TCSAFLUSH, &quiet);
    }
    std::string out;
    int ch;
    while ((ch = getchar()) != EOF && ch != '\n')
        out += (char)ch;
    if (tty)
        tcsetattr(0, TCSAFLUSH, &was);
    fputs("\n", stderr);
    return out;
}

/* pondctl unlock: give a pondd that started locked (locked.h) what opens pond.key. The passphrase isn't sent: the key it gives is,
 * sealed to the key that pondd made for this. */
static int unlock_pondd(const Config &cfg, const Unlock &unlock)
{
    std::string err, kind, kw;
    LockedKey lk;
    if (!key_wrapped(cfg.data_dir))
        return die("pond.key is plain: pondd never waits to be unlocked");
    if (!wrapping_key(cfg.data_dir, unlock, kind, kw, err) || !read_locked(cfg.data_dir, lk, err))
        return die(err);
    std::string host = cfg.listen[0];
    if (host == "0.0.0.0")
        host = "127.0.0.1";
    else if (host == "::")
        host = "::1";
    if (host.find(':') != std::string::npos)
        host = "[" + host + "]";
    trantor::EventLoopThread loop;
    loop.run();
    /* the certificate proves nothing here: what answers signs with the unlock key, or isn't believed */
    auto client = drogon::HttpClient::newHttpClient("https://" + host + ":" + std::to_string(cfg.chat_port), loop.getLoop(), false, false);
    auto ask = [&](drogon::HttpMethod m, const std::string &body) {
        auto r = drogon::HttpRequest::newHttpRequest();
        r->setMethod(m);
        r->setPathEncode(false);
        r->setPath("/unlock/v1?id=" + lk.id);
        if (m == drogon::Post) {
            r->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            r->setBody(body);
        }
        return client->sendRequest(r, 15);
    };
    auto [res, offer] = ask(drogon::Get, "");
    if (res != drogon::ReqResult::Ok)
        return die("pondd doesn't answer at " + host + ":" + std::to_string(cfg.chat_port) + ": is it running?");
    if (offer->getStatusCode() != drogon::k200OK)
        return die("pondd isn't waiting to be unlocked");
    const std::string body = unlock_body(lk, offer->body(), kind, kw);
    if (body.empty())
        return die("what answers isn't a locked pondd with this pond.key. If the key was replaced since pondd started, restart pondd");
    auto [res2, done] = ask(drogon::Post, body);
    if (res2 != drogon::ReqResult::Ok || done->getStatusCode() != drogon::k204NoContent)
        return die("pondd did not unlock");
    printf("unlocked\n");
    return 0;
}

/* pondctl key allow|disallow <member>: whose Puddle may unlock this Pond. Needs no key. */
static int key_allow(const Config &cfg, bool allow, const std::string &who)
{
    std::string err, id = who;
    DbPtr db = connect_db(cfg.db);
    if (!migrate(db, cfg.db, err))
        return die(err);
    Who w;
    if (find_member(db, who, w, err))
        id = w.id;
    else if (allow || !unlockers(cfg.data_dir).count(who)) /* someone who has left can still be taken out, by id */
        return die(err);
    if (allow && w.role != "operator")
        return die((w.name.empty() ? id : w.name) + " is not an operator");
    if (!allow_unlock(cfg.data_dir, id, allow, err))
        return die(err);
    if (allow)
        printf("%s may unlock this Pond. They now turn it on in their app: Server Settings.\n", w.name.empty() ? id.c_str() : w.name.c_str());
    else
        printf("%s may no longer unlock this Pond. An old copy of pond.key could still be opened with their Puddle's key:\n"
               "if that matters, replace the Pond's key (pondctl key replace).\n", w.name.empty() ? id.c_str() : w.name.c_str());
    return 0;
}

/* pondctl key ...: how pond.key is kept (key.h) */
static int key_command(const Config &cfg, const Unlock &unlock, const std::vector<std::string> &args)
{
    std::string err, id;
    if (args.empty()) {
        bool wrapped = key_wrapped(cfg.data_dir, &id);
        PondKey k;
        if (!wrapped && !load_key(cfg.data_dir, k, err))
            return die(err);
        printf("id       %s\npond.key %s\n", wrapped ? id.c_str() : k.id.c_str(),
               wrapped ? "wrapped: pondd needs its secret or passphrase to start" : "plain: anyone with a copy of the data folder has it");
        printf("backup   %s\n", access((cfg.data_dir + "/pond.keys").c_str(), F_OK) == 0 ? "made: the key can be replaced (pondctl key replace)"
                                                                                           : "none: a stolen key can't be replaced (pondctl key backup)");
        for (const auto &[member, given] : unlockers(cfg.data_dir))
            printf("unlocks  %s%s\n", member.c_str(), given ? "" : " (allowed; not turned on in their app yet)");
        return 0;
    }
    if (args[0] == "code") { /* ezp2p/pond#59: which Pond, and the sealing key only it has */
        PondKey k;
        if (args.size() != 1)
            return usage();
        if (!load_key(cfg.data_dir, k, err, unlock))
            return die(err);
        printf("%s-%s\n", k.id.c_str(), base32(k.seal_pub, 32).c_str());
        return 0;
    }
    if (args[0] == "backup" || args[0] == "replace") {
        if (args.size() != 1)
            return usage();
        const bool replacing = args[0] == "replace";
        PondKey now;
        if (!load_key(cfg.data_dir, now, err, unlock))
            return die(err);
        if (replacing == now.chain.empty())
            return die(replacing ? "this Pond has no backup key: make one first (pondctl key backup)"
                                 : "this Pond has a backup key already; replacing the Pond's key gives a new one");
        std::string backup, next;
        if (replacing)
            backup = read_hidden("backup key: ");
        if (!make_backup_key(next))
            return die("no randomness");
        /* shown before anything changes: once it has, this is the only copy */
        printf("\nThe %sbackup key, shown only now:\n\n ", replacing ? "new " : "");
        for (size_t i = 0; i < next.size(); i += 4)
            printf(" %s", next.substr(i, 4).c_str());
        printf("\n\nWrite it down and keep it somewhere other than this server. Without it the Pond's key can't be replaced again.\n");
        fflush(stdout);
        fputs("Type yes once you have: ", stderr);
        char line[16] = "";
        if (!fgets(line, sizeof line, stdin) || strncmp(line, "yes", 3) != 0)
            return die("nothing was changed");
        if (!(replacing ? replace_key(cfg.data_dir, unlock, backup, next, err) : start_chain(cfg.data_dir, unlock, next, err)))
            return die(err);
        if (!replacing) {
            printf("Done. Restart pondd, so members' Puddles hear of it.\n");
            return 0;
        }
        printf("This Pond has a new key, and the same id. Restart pondd now: until then it uses the old key.\n"
               "Invite links given out before no longer work: make new ones.\n");
        if (key_wrapped(cfg.data_dir))
            printf("pond.key is wrapped for what opened it just now; add any other way again with pondctl key wrap.\n");
        return 0;
    }
    Unlock ways;
    if (args[0] == "wrap") {
        bool pass = false;
        for (size_t i = 1; i < args.size(); i++) {
            if (args[i] == "--secret-file" && i + 1 < args.size()) {
                std::ifstream f(args[++i], std::ios::binary);
                std::stringstream s;
                s << f.rdbuf();
                ways.secret = s.str();
                while (!ways.secret.empty() && (ways.secret.back() == '\n' || ways.secret.back() == '\r'))
                    ways.secret.pop_back();
                if (!f)
                    return die("cannot read " + args[i]);
            } else if (args[i] == "--passphrase") {
                pass = true;
            } else {
                return usage();
            }
        }
        if (pass) {
            std::string again;
            ways.passphrase = read_hidden("new passphrase: ");
            again = read_hidden("again: ");
            if (ways.passphrase.empty() || ways.passphrase != again)
                return die("the two passphrases differ, or are empty");
        }
        if (ways.secret.empty() && ways.passphrase.empty())
            return die("say how to unlock it: --secret-file <file>, --passphrase, or both");
    } else if (args[0] != "unwrap" || args.size() != 1) {
        return usage();
    }
    if (!rewrap_key(cfg.data_dir, unlock, ways, err))
        return die(err);
    printf("%s\n", ways.secret.empty() && ways.passphrase.empty() ? "pond.key is plain again"
                                                                  : "pond.key is wrapped: give pondd its secret or passphrase to start it");
    return 0;
}

int main(int argc, char **argv)
{
    std::string path = "pond.yaml";
    std::vector<std::string> args;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc)
            path = argv[++i];
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help"))
            return fputs(USAGE, stdout), 0;
        else
            args.push_back(argv[i]);
    }
    if (args.empty())
        return usage();
    Config cfg;
    std::string err;
    if (!load_config(path, cfg, err))
        return die(err);
    std::string cmd = args[0], sub = args.size() > 1 ? args[1] : "";
    args.erase(args.begin());

    trantor::Logger::setLogLevel(trantor::Logger::kWarn);
    if (cmd == "key" && (sub == "allow" || sub == "disallow"))
        return args.size() == 2 ? key_allow(cfg, sub == "allow", args[1]) : usage();
    /* pond.key wrapped (key.h): unlocked as pondd unlocks it */
    Unlock unlock;
    if (cmd != "init" && !unlock_from_env(cfg.unlock_secret_file, key_wrapped(cfg.data_dir) && isatty(0), unlock, err))
        return die(err);
    if (cmd == "unlock")
        return args.empty() ? unlock_pondd(cfg, unlock) : usage();
    if (cmd == "key")
        return key_command(cfg, unlock, args);
    PondKey key;
    if (cmd == "init") {
        if (args.size() != 1)
            return usage();
        if (!create_key(cfg.data_dir, key, err) || !ensure_certificate(cfg.data_dir, err))
            return die(err);
    } else if (!load_key(cfg.data_dir, key, err, unlock)) {
        return die(err);
    }

    DbPtr db = connect_db(cfg.db);
    if (!migrate(db, cfg.db, err))
        return die(err);
    Service svc(db, key, cfg.data_dir);
    /* invites carry the Pond's sealing key, `k` (spec/09, "First contact"): the join is sealed to it, so nothing in it can be
     * read on the way, whatever carries it */
    svc.link_address = link_address(cfg);
    try {
        svc.voice_on = cfg.voice.on && (Voice::built() || !sync_wait(svc.voice_servers()).empty());
    } catch (const drogon::orm::DrogonDbException &e) {
        return die(std::string("database: ") + e.base().what());
    }
    try {
        return run(cfg, svc, db, key, cmd, sub, args);
    } catch (const drogon::orm::DrogonDbException &e) {
        return die(std::string("database: ") + e.base().what());
    }
}

/* One command, once the key and database are ready. */
static int run(const Config &cfg, Service &svc, const DbPtr &db, const PondKey &key, const std::string &cmd, const std::string &sub,
               std::vector<std::string> &args)
{
    /* what an admin action said: "" is done, anything else is why not */
    auto done = [](const Outcome &o) { return o.empty() ? 0 : die(o); };
    if (cmd == "init") {
        Outcome o = sync_wait(svc.set_name(args[0], std::nullopt));
        if (!o.empty())
            return die(o);
        sync_wait(svc.channel_create("general", "")); /* already there when init is run again on the same database */
        printf("Pond %s made, id %s, with a channel #general.\nMake an invite with: pondctl invite create\n", args[0].c_str(),
               key.id.c_str());
        return 0;
    }
    if (cmd == "info") {
        Result r = db->execSqlSync("SELECT (SELECT COUNT(*) FROM members WHERE left_ms IS NULL),"
                                   " (SELECT COUNT(*) FROM channels WHERE deleted = 0), (SELECT COUNT(*) FROM messages)");
        printf("name         %s\nid           %s\nseal key     %s\naddress      %s\nmembers      %s\nchannels     %s\nmessages     %s\n",
               sync_wait(svc.setting("name")).c_str(), key.id.c_str(), hex(key.seal_pub, 32).c_str(), link_address(cfg).c_str(),
               text(r[0][0]).c_str(), text(r[0][1]).c_str(), text(r[0][2]).c_str());
        for (size_t i = 1; i < cfg.addresses.size(); i++)
            printf("also at      %s\n", cfg.addresses[i].c_str());
        return 0;
    }
    if (cmd == "name") {
        std::string description = "\x01";
        if (!options(args, {{"--description", &description}}) || args.size() != 1)
            return usage();
        std::optional<std::string> d;
        if (description != "\x01")
            d = description;
        return done(sync_wait(svc.set_name(args[0], d)));
    }
    if (cmd == "icon") {
        if (args.size() != 1)
            return usage();
        if (args[0] == "off")
            return done(sync_wait(svc.set_icon(std::nullopt)));
        std::ifstream in(args[0], std::ios::binary);
        std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()), hash;
        if (!in.good() && !in.eof())
            return die("cannot read " + args[0]);
        Outcome o = svc.store_picture(bytes, hash);
        if (!o.empty())
            return die(o);
        Outcome set = sync_wait(svc.set_icon(hash));
        if (set.empty())
            sync_wait(svc.log_admin("pondctl", "set_icon", "", hash));
        return done(set);
    }
    if (cmd == "channel") {
        args.erase(args.begin());
        std::string topic, server;
        bool voice = std::erase(args, std::string("--voice")) > 0;
        if (!options(args, {{"--topic", &topic}, {"--server", &server}}))
            return usage();
        if (sub == "create" && args.size() == 1)
            return done(sync_wait(svc.channel_create(args[0], topic, voice ? "voice" : "text", server == "any" ? "" : server)));
        if (voice || !server.empty())
            return usage();
        if (sub == "server" && args.size() == 2)
            return done(sync_wait(svc.channel_voice(args[0], args[1] == "any" ? "" : args[1])));
        if (sub == "list" && args.empty()) {
            Result r = db->execSqlSync("SELECT name, id, topic, kind FROM channels WHERE deleted = 0 ORDER BY position, id");
            for (const auto &row : r)
                printf("#%-24s %s  %-5s  %s\n", text(row[0]).c_str(), text(row[1]).c_str(), text(row[3]).c_str(), text(row[2]).c_str());
            return 0;
        }
        if (sub == "rename" && args.size() == 2)
            return done(sync_wait(svc.channel_rename(args[0], args[1])));
        if (sub == "topic" && args.size() == 2)
            return done(sync_wait(svc.channel_topic(args[0], args[1])));
        if (sub == "delete" && args.size() == 1)
            return done(sync_wait(svc.channel_delete(args[0])));
        return usage();
    }
    if (cmd == "voice") {
        args.erase(args.begin());
        if (sub == "add" && args.size() == 1) {
            std::string id;
            Outcome o = sync_wait(svc.voice_server_add(args[0], &id));
            if (o.empty()) {
                sync_wait(svc.log_admin("pondctl", "voice_server_add", id, ""));
                printf("voice server %s added: a running pondd uses it within a few seconds\n", id.c_str());
            }
            return done(o);
        }
        if (sub == "list" && args.empty()) {
            for (const VoiceServer &v : sync_wait(svc.voice_servers()))
                printf("%s  %-32s  %s\n", v.id.c_str(), v.address.c_str(), v.location.empty() ? "-" : v.location.c_str());
            return 0;
        }
        if (sub == "remove" && args.size() == 1) {
            Outcome o = sync_wait(svc.voice_server_remove(args[0]));
            if (o.empty())
                sync_wait(svc.log_admin("pondctl", "voice_server_remove", args[0], ""));
            return done(o);
        }
        return usage();
    }
    if (cmd == "invite") {
        args.erase(args.begin());
        std::string uses, expires;
        if (!options(args, {{"--uses", &uses}, {"--expires", &expires}}))
            return usage();
        if (sub == "create" && args.empty()) {
            int n = uses.empty() ? 0 : atoi(uses.c_str());
            int64_t until = expires.empty() ? 0 : parse_expiry(expires);
            if ((!uses.empty() && n <= 0) || (!expires.empty() && until <= now_ms()))
                return die("--uses is a number above 0; --expires is like 7d, 24h, 90m or a date to come (YYYY-MM-DD)");
            auto token = std::make_shared<std::string>();
            Outcome o = sync_wait(svc.invite_create(n, until, token));
            if (!o.empty())
                return die(o);
            const std::string link = svc.invite_link(*token);
            printf("%s\n", link.c_str());
            if (isatty(1)) print_qr(stdout, link); /* a script reading the link gets only the link */
            fprintf(stderr, "%s, %s\n", n ? (std::to_string(n) + (n == 1 ? " use" : " uses")).c_str() : "unlimited uses",
                    until ? ("expires " + when(until)).c_str() : "never expires");
            return 0;
        }
        if (sub == "list" && args.empty()) {
            Result r = db->execSqlSync("SELECT token, uses, max_uses, expires_ms, revoked FROM invites ORDER BY created_ms");
            int64_t now = now_ms();
            for (const auto &row : r) {
                std::string state = num(row[4])                                    ? "revoked"
                                    : !row[3].isNull() && num(row[3]) <= now        ? "expired"
                                    : !row[2].isNull() && num(row[1]) >= num(row[2]) ? "used up"
                                                                                     : "open";
                printf("%s  %-8s %s/%s uses  %s\n", text(row[0]).c_str(), state.c_str(), text(row[1]).c_str(),
                       row[2].isNull() ? "unlimited" : text(row[2]).c_str(), row[3].isNull() ? "no expiry" : ("until " + when(num(row[3]))).c_str());
            }
            return 0;
        }
        if (sub == "revoke" && args.size() == 1)
            return done(sync_wait(svc.invite_revoke(args[0])));
        if (sub == "passphrase" && !args.empty()) {
            std::string words;
            if (!(args.size() == 1 && args[0] == "--remove"))
                for (const std::string &w : args)
                    words += (words.empty() ? "" : " ") + w;
            return done(sync_wait(svc.passphrase_set(words)));
        }
        if (sub == "code" && args.empty()) {
            auto code = std::make_shared<std::string>();
            Outcome o = sync_wait(svc.passphrase_code(code));
            if (!o.empty())
                return die(o);
            printf("%s\n", code->c_str());
            fprintf(stderr, "good once, for a week, with the address %s\n", link_address(cfg).c_str());
            return 0;
        }
        return usage();
    }
    if (cmd == "files") {
        if (!args.empty())
            args.erase(args.begin());
        if (sub.empty() && args.empty()) {
            int64_t max = sync_wait(svc.files_max());
            auto [count, bytes] = sync_wait(svc.files_usage());
            printf("largest file  %s\nkept         %lld file(s), %s\n", max ? size_text(max).c_str() : "off (members cannot send files)",
                   (long long)count, size_text(bytes).c_str());
            const int64_t total = sync_wait(svc.files_total());
            const std::string rule = sync_wait(svc.files_types());
            printf("total         %s\n", total ? size_text(total).c_str() : "no limit");
            printf("kinds         %s\n", rule.empty() ? "any" : rule.c_str());
            return 0;
        }
        if (sub == "total" && args.size() == 1) {
            int64_t b = parse_size(args[0]);
            if (b < 0)
                return die("a size is like 25M, 1G or 500K, or off");
            return done(sync_wait(svc.set_files_total(b)));
        }
        if (sub == "types" && args.size() == 1 && args[0] == "any")
            return done(sync_wait(svc.set_files_types("")));
        if (sub == "types" && args.size() == 2)
            return done(sync_wait(svc.set_files_types(args[0] + ":" + args[1])));
        if (sub == "max-size" && args.size() == 1) {
            int64_t b = parse_size(args[0]);
            if (b < 0)
                return die("a size is like 25M, 1G or 500K, or off");
            return done(sync_wait(svc.set_files_max(b)));
        }
        return usage();
    }
    if (cmd == "dms") {
        if (!args.empty())
            args.erase(args.begin());
        if (sub.empty() && args.empty()) {
            Service::DmSettings d = sync_wait(svc.dm_settings());
            printf("direct messages  %s\nlargest file     %s\n", d.on ? "on" : "off",
                   d.files_max ? size_text(d.files_max).c_str() : "off (no files in direct messages)");
            return 0;
        }
        if ((sub == "on" || sub == "off") && args.empty())
            return done(sync_wait(svc.set_dms(sub == "on", std::nullopt)));
        if (sub == "files" && args.size() == 2 && args[0] == "max-size") {
            int64_t b = parse_size(args[1]);
            if (b < 0)
                return die("a size is like 25M, 1G or 500K, or off");
            return done(sync_wait(svc.set_dms(std::nullopt, b)));
        }
        return usage();
    }
    if (cmd == "member") {
        if (!args.empty())
            args.erase(args.begin());
        std::string reason, lasting;
        bool flag_yes = false;
        for (auto it = args.begin(); it != args.end();)
            if (*it == "--yes") {
                flag_yes = true;
                it = args.erase(it);
            } else {
                ++it;
            }
        if (!options(args, {{"--reason", &reason}, {"--for", &lasting}}))
            return usage();
        if (sub == "list" && args.empty()) {
            Result r = db->execSqlSync("SELECT id, JSON_VALUE(profile, '$.display_name'), joined_ms, role FROM members WHERE left_ms IS NULL"
                                       " ORDER BY FIELD(role, 'operator', 'administrator', 'member'), joined_ms");
            for (const auto &row : r)
                printf("%s  %-24s %-14s joined %s\n", text(row[0]).c_str(), row[1].isNull() ? "(no profile)" : text(row[1]).c_str(),
                       text(row[3]).c_str(), when(num(row[2])).c_str());
            return 0;
        }
        if (sub == "bans" && args.size() == 1 && args[0] == "export") {
            const std::string out = sync_wait(svc.bans_export());
            fputs(out.c_str(), stdout);
            return 0;
        }
        if (sub == "bans" && args.size() == 2 && args[0] == "import") {
            std::ifstream file;
            if (args[1] != "-") {
                file.open(args[1]);
                if (!file)
                    return die("cannot read " + args[1]);
            }
            std::stringstream all;
            all << (args[1] == "-" ? std::cin.rdbuf() : file.rdbuf());
            int applied = 0;
            Outcome o = sync_wait(svc.bans_import(all.str(), "pondctl", applied));
            if (o.empty())
                printf("%d ban(s) applied\n", applied);
            return done(o);
        }
        if (sub == "bans" && args.empty()) {
            Result r = db->execSqlSync("SELECT b.member, JSON_VALUE(m.profile, '$.display_name'), b.by_who, b.reason, b.ts_ms, b.until_ms FROM bans b"
                                       " LEFT JOIN members m ON m.id = b.member WHERE b.until_ms IS NULL OR b.until_ms > ?"
                                       " ORDER BY b.ts_ms", now_ms());
            for (const auto &row : r)
                printf("%s  %-24s banned %s by %s%s%s\n", text(row[0]).c_str(), row[1].isNull() ? "(no profile)" : text(row[1]).c_str(),
                       when(num(row[4])).c_str(), text(row[2]).substr(0, 12).c_str(),
                       row[5].isNull() ? "" : (" until " + when(num(row[5]))).c_str(), text(row[3]).empty() ? "" : (": " + text(row[3])).c_str());
            return 0;
        }
        if (sub == "unban" && args.size() == 1)
            return done(sync_wait(svc.unban(args[0], "pondctl")));
        Who w;
        std::string why;
        if ((sub == "offer" || sub == "role") && args.size() == 2) {
            auto role = role_of_name(args[1]);
            if (!role || (sub == "offer" && role == Role::MEMBER))
                return die(sub == "offer" ? "offer operator or administrator" : "a role is member, administrator or operator");
            if (!find_member(db, args[0], w, why))
                return die(why);
            auto now = role_of_name(w.role).value_or(Role::MEMBER);
            printf("%s\n  name    %s\n  role    %s\n  joined  %s\n", w.id.c_str(), w.name.empty() ? "(no profile)" : w.name.c_str(),
                   w.role.c_str(), when(w.joined).c_str());
            if (sub == "role" && *role > now)
                return die("a role is offered, not given: pondctl member offer " + w.id + " " + args[1]);
            if (*role == now && sub == "offer")
                return die((w.name.empty() ? w.id : w.name) + " is already " + w.role);
            std::string q = sub == "offer" ? "Offer " + args[1] + " to " + (w.name.empty() ? w.id.substr(0, 12) : w.name) + "?"
                                           : "Make " + (w.name.empty() ? w.id.substr(0, 12) : w.name) + " " + args[1] + "?";
            if (!flag_yes && !confirm(q))
                return die("nothing changed");
            if (sub == "offer") {
                Outcome o = sync_wait(svc.offer_role(w.id, *role));
                if (!o.empty())
                    return die(o);
                printf("Offered. They will see it in their app, and it lapses in 7 days unless they answer.\n");
                return 0;
            }
            return done(sync_wait(svc.set_role(w.id, *role, "pondctl")));
        }
        if ((sub == "remove" || sub == "ban") && args.size() == 1) {
            const int64_t until = lasting.empty() ? 0 : parse_expiry(lasting);
            if (!lasting.empty() && (sub != "ban" || until <= now_ms()))
                return die("--for is like 7d, 24h, 90m or a date to come (YYYY-MM-DD), and goes with ban");
            if (!find_member(db, args[0], w, why)) {
                if (sub == "ban" && args[0].size() == 52) /* someone who has left can still be banned, by id */
                    return done(sync_wait(svc.ban(args[0], reason, "pondctl", until)));
                return die(why);
            }
            if (sub == "remove") {
                Outcome o = sync_wait(svc.member_remove(w.id));
                if (o.empty())
                    sync_wait(svc.log_admin("pondctl", "remove", w.id, ""));
                return done(o);
            }
            return done(sync_wait(svc.ban(w.id, reason, "pondctl", until)));
        }
        return usage();
    }
    if (cmd == "message") {
        /* editing and deleting messages (docs/design.md, "Editing and deleting messages"): the id is the one in the app's
         * message log, or in `message show` */
        if (!args.empty())
            args.erase(args.begin());
        const bool flag_yes = std::erase(args, std::string("--yes")) > 0;
        const int64_t id = args.size() == 1 ? strtoll(args[0].c_str(), nullptr, 10) : 0;
        if (id <= 0)
            return usage();
        if (sub == "show") {
            auto out = std::make_shared<std::string>();
            Outcome o = sync_wait(svc.message_show(id, out));
            if (!o.empty())
                return die(o);
            fputs(out->c_str(), stdout);
            return 0;
        }
        if (sub == "delete")
            return done(sync_wait(svc.message_delete_ctl(id)));
        if (sub == "purge") {
            if (!flag_yes && !confirm("Erase message " + args[0] + " and its files for good? Nothing can bring them back."))
                return die("nothing changed");
            return done(sync_wait(svc.message_purge_ctl(id)));
        }
        return usage();
    }
    if (cmd == "log") {
        int n = sub.empty() ? 20 : atoi(sub.c_str());
        Result r = db->execSqlSync("SELECT ts_ms, by_who, action, target, detail FROM admin_log ORDER BY id DESC LIMIT ?", (int64_t)(n > 0 ? n : 20));
        for (auto row = r.rbegin(); row != r.rend(); ++row)
            printf("%s  %-12s %-15s %s%s\n", when(num((*row)[0])).c_str(), text((*row)[1]).substr(0, 12).c_str(), text((*row)[2]).c_str(),
                   text((*row)[3]).substr(0, 16).c_str(), text((*row)[4]).empty() ? "" : ("  " + text((*row)[4])).c_str());
        return 0;
    }
    return usage();
}
