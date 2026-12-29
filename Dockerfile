# pondd and pondctl as a container image. The database is MariaDB in a container of its own: compose.yaml runs both.
#
#   docker compose up -d                                     # with POND_ADDRESS and POND_NAME set (docs/docker.md)
#   docker compose exec pond pondctl invite create           # the pond://… link to give out
#
# What the Pond keeps besides the database (pond.yaml, its key, its certificate, uploads) is in the /data volume.

FROM debian:trixie-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates \
      libssl-dev libmariadb-dev libhiredis-dev libjsoncpp-dev libyaml-cpp-dev uuid-dev zlib1g-dev libqrencode-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY patches patches
COPY src src
COPY third_party third_party
COPY tests tests
# Drogon and libdatachannel are fetched and built here, at the releases CMakeLists.txt names, and linked in
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
 && cmake --build build --parallel 4 --target pondd pondctl \
 && strip build/pondd build/pondctl

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 libmariadb3 libhiredis1.1.0 libjsoncpp26 libyaml-cpp0.8 libuuid1 zlib1g libqrencode4 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin pond \
 && mkdir /data && chown pond:pond /data && chmod 700 /data
COPY --from=build /src/build/pondd /src/build/pondctl /usr/local/bin/
COPY dist/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY pond.yaml.example /usr/local/share/pond/pond.yaml.example

USER pond
WORKDIR /data
ENV HOME=/data
VOLUME /data
# HTTPS, and voice on UDP at the same port number
EXPOSE 443 443/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
