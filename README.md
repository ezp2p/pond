# pond

Community servers for Puddle: someone runs a Pond, makes text channels, and gives out invite links; people join from their
Puddle. The design is on the [wiki](https://www.ezp2p.org/wiki/pond/design/) and the routes in [api/pond.yaml](api/pond.yaml).

What a Pond says to Puddles follows the Puddle Protocol (`ezp2p/protocol`); [the wiki](https://www.ezp2p.org/wiki/pond/design/protocol/) says
which parts Pond implements and what the protocol asks of it next.

- `pondd` is the service. It has no UI and serves HTTPS on its chat port (TCP) and voice on its voice port (UDP), both 443 unless set.
- `pondctl` is the admin's tool. It runs on the same machine and uses the same config.

## Docker

The quickest way to run one: `ghcr.io/ezp2p/pond` (amd64 and arm64), with MariaDB beside it. Take
[compose.yaml](compose.yaml) and [.env.example](.env.example) (as `.env`, filled in), then:

```sh
docker compose up -d
docker exec pond pondctl invite create     # the pond://… link to give out
```

`:latest` is the newest release and `:dev` the newest build of `dev`. [The wiki](https://www.ezp2p.org/wiki/pond/docker/) says more.

## Build

It is C++20, built on [Drogon](https://github.com/drogonframework/drogon), which CMake fetches and builds the first time
(a few minutes). It needs MariaDB (the server, and its C client), OpenSSL 3 or later, hiredis, jsoncpp and yaml-cpp. It
shares one library with Puddle and Levee, libpuddle-proto (the protocol's bytes), from the submodule `third_party/protocol`:
clone with `--recurse-submodules`, or run `git submodule update --init`.

```sh
brew install mariadb openssl hiredis jsoncpp yaml-cpp qrencode
# or: apt install mariadb-server libmariadb-dev libssl-dev libhiredis-dev libjsoncpp-dev libyaml-cpp-dev uuid-dev zlib1g-dev libqrencode-dev
scripts/build.sh                           # builds and runs the tests (each test starts a throwaway MariaDB and pondd)
```

The end-to-end test also needs a built Puddle to join the Pond with: it looks for `../puddle/build/puddled` (set
`-DPUDDLED=` for another), and is skipped without one.

## Several pondds

One `pondd` needs only MariaDB. To run several behind a load balancer, on Kubernetes with an autoscaler for instance, add
Redis or Valkey (`redis:` in `pond.yaml`), give them all the same data folder, and put voice on voice servers.
[The wiki](https://www.ezp2p.org/wiki/pond/scaling/) says how, and [dist/kubernetes](dist/kubernetes) has manifests.

## Upgrades

Nobody recreates a Pond to update it. A change to the database is a new step in `migrate` (`src/db.cpp`), which `pondd`
runs when it starts; a change to what members' Puddles send or read keeps the ones before it working. Each is listed on
the wiki's [upgrades](https://www.ezp2p.org/wiki/puddle/design/upgrades/) page.

## Run

```sh
mariadb -e "CREATE DATABASE pond; CREATE USER pond@localhost IDENTIFIED BY 'secret'; GRANT ALL ON pond.* TO pond@localhost"
cp pond.yaml.example pond.yaml            # and edit it
build/pondctl init "My Pond"              # makes the key, the tables and #general
build/pondctl invite create --uses 10 --expires 7d
build/pondd
```

Give out the `pond://…` link that `invite create` prints. Someone joins by pasting it into Puddle (the + at the bottom of the
server rail). Or give them the Pond's address and something short to type there: `pondctl invite passphrase <words>` sets a
passphrase (`--remove` takes it away), and `pondctl invite code` makes a code that lets one person in.

`scripts/dev.sh` starts a throwaway MariaDB and a Pond with an invite, for trying things out.

## Voice servers

A Pond carries its own voice. It can also use other machines for it: a `pondd` with `voice_only: true` in its `pond.yaml`
is a voice server, with no Pond and no database of its own.

```sh
pondd -c voice.yaml                        # voice_only, address, data_dir, ports, voice.location
pondd -c voice.yaml --voice-link           # voice://host:port?secret=…  (the secret is the voice server: keep it private)
pondctl voice add 'voice://…'              # on the Pond; `voice list`, `voice remove <id>`
pondctl channel server lounge AU           # any (the default), a country, a state (AU-WA), pond, or a voice server's id
```

Members still ask the Pond to join; only their sound and pictures go to the voice server, so its UDP voice port must be
reachable by them, and its TCP port by the Pond. A channel is carried by one server at a time.

## Docs, decisions and what's next

The design documents that used to be in `docs/` are on the website wiki ([Pond design](https://www.ezp2p.org/wiki/pond/design/), source in
`ezp2p/website` under `src/wiki/pond/`). A comment or spec that names `docs/design.md`, `docs/dms.md`, `docs/voice.md`
or `docs/protocol.md` means the wiki page of that name. When a change alters the design, update the wiki page in a
website pull request alongside. The decisions made along the way are under [Decisions](https://www.ezp2p.org/wiki/decisions/), and the work
still to do is on the [project board](https://github.com/orgs/ezp2p/projects/1).
