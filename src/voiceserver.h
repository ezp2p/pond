#pragma once

/* A voice server of a Pond: a pondd that carries voice and nothing else (`voice_only: true` in its pond.yaml), with no
 * database and no key of a Pond. The Pond stays in charge: a member asks the Pond to join a voice channel, the Pond asks the
 * voice server, and only the sound and pictures go between the member and the voice server. The voice server never calls the
 * Pond; the Pond asks it who is there.
 *
 * The two share a secret, which the voice server prints in a link (`pondd --voice-link`) and the Pond's admin gives the Pond
 * (`pondctl voice add`). Requests and answers are sealed with it, so TLS only carries them and no certificate matters. */

#include <json/json.h>

#include <array>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace pond {

struct Config;

namespace voicewire {

constexpr const char *PATH = "/voice-server/v1";

using Nonce = std::array<unsigned char, 12>;

/* A nonce and `text` sealed under `secret`; `aad` says which way it goes. "" if it couldn't be. */
std::string seal(std::string_view secret, std::string_view aad, std::string_view text);
/* The reverse, with the nonce in `nonce`; nullopt if it isn't ours, or was changed */
std::optional<std::string> open(std::string_view secret, std::string_view aad, std::string_view sealed, Nonce *nonce);
std::string request_aad();
std::string answer_aad(const Nonce &request);

/* voice://host[:port]?secret=<64 hex>. false if it isn't one. */
bool parse_link(const std::string &link, std::string &address, std::string &secret);

/* Where a voice server is said to be: "" (not said), "AU", or "AU-WA" (ISO 3166-2). */
bool location_ok(std::string_view location);
/* Does `choice` ("" any, "AU", "AU-WA", a server's id) allow the server `id` at `location`? */
bool matches(std::string_view choice, std::string_view id, std::string_view location);

} // namespace voicewire

/* The secret of the voice server whose data folder `dir` is, made the first time. "" if it can't be. */
std::string voice_secret(const std::string &dir);

/* pondd as a voice server: serve until asked to stop. The process's exit code. */
int run_voice_server(const Config &cfg);

} // namespace pond
