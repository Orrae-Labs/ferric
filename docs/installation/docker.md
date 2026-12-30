---
title: Installation via Docker
description: "Run Ferric in Docker or Docker Compose: build the image, start a container, verify, and manage containers."
---

Ferric runs in Docker from an image that you build. There are no published images.

## Prerequisites

- Docker on the host. See the official [Docker installation guide](https://docs.docker.com/get-started/get-docker/) if you need it.
- Git, and Internet access for the build.

## Installation steps

### 1. Build the Ferric Docker image

```sh
git clone https://github.com/Orrae-Labs/ferron -b develop-3.x
cd ferron
git submodule update --init --recursive
docker build -t ferric:3 .
```

### 2. Run the Ferric container

```sh
docker run --name myferric -d -p 80:80 --restart=always ferric:3
```

The flags:

- `--name myferric`: names the container `myferric`.
- `-d`: runs the container in the background.
- `-p 80:80`: maps container port 80 to host port 80.
- `--restart=always`: restarts the container after a stop or a reboot.

## Verifying the installation

```sh
docker ps
```

The output lists a running container named `myferric`.

Open `http://localhost` in a browser. The page shows "Ferric is ready to serve." when the server works.

You can also use `curl`:

```sh
curl http://localhost
```

## File structure

The Docker image contains these paths:

- `/usr/local/bin/ferric`: Ferric web server
- `/usr/local/bin/ferric-fmt`: configuration formatter
- `/usr/local/bin/ferric-passwd`: user password generation tool
- `/usr/local/bin/ferric-precompress`: static file precompression tool
- `/usr/local/bin/ferric-serve`: static file serving with no configuration
- `/var/cache/ferric-acme`: ACME cache directory, unless the configuration sets another path
- `/var/www/ferric`: default web root
- `/etc/ferric/conf.d`: directory for split configuration files
- `/etc/ferric/conf.d/00-default.conf`: default configuration

## Managing the Ferric container

Stop the container:

```sh
docker stop myferric
```

Docker sends `SIGTERM` to Ferric, which then lets clients finish for 5 seconds. Docker ends the container after 10 seconds. If you set a longer [`shutdown_timeout`](/docs/configuration/server/core-directives#stopping-the-server), raise that limit as well:

```sh
docker stop --time 60 myferric
```

In Docker Compose, use `stop_grace_period: 60s`.

Start it again:

```sh
docker start myferric
```

Reload the configuration without a restart:

```sh
docker kill --signal HUP myferric
```

Remove the container:

```sh
docker rm -f myferric
```

View the access and error logs:

```sh
docker logs myferric
```

> [!tip]
> The Ferric Docker image writes structured JSON access logs by default. The logs carry trace IDs that correlate with error logs and are easy to search with `grep`.

### Scripts and commands in the container

Ferric is the first process (PID 1) of the container. It doesn't clean up after processes that others have left behind, such as background processes of a CGI script. They stay in the process list as zombies once they have ended. If you use such scripts, add `--init` to `docker run`, or `init: true` in Docker Compose. Docker then starts a small init process that cleans up and passes signals on to Ferric.

## Using Ferric with Docker Compose

Define a Ferric service in `docker-compose.yml`:

```yaml
services:
  ferric:
    image: ferric:3
    ports:
      - "80:80"
    restart: always
```

Start it:

```sh
docker compose up -d
```

### Example: Ferric with Docker Compose and automatic TLS

This `docker-compose.yml` serves HTTPS with automatic TLS:

```yaml
services:
  ferric:
    image: ferric:3
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp" # HTTP/3 + QUIC
    volumes:
      - "./ferric-conf.d:/etc/ferric/conf.d"
      - "ferric-acme:/var/cache/ferric-acme"
    restart: always

volumes:
  ferric-acme:
```

The `ferric-acme` volume keeps the ACME cache. Without it, the server obtains a new certificate on each restart.

A configuration in `ferric-conf.d/ferric.conf`:

```ferric
example.com {
    root /var/www/ferric
}
```

Start it:

```sh
docker compose up -d
```

## Other base images

The repository has three Dockerfiles:

- `Dockerfile`: Distroless base, statically linked binaries.
- `Dockerfile.alpine`: Alpine Linux base, statically linked binaries.
- `Dockerfile.debian`: Debian GNU/Linux base, dynamically linked binaries that need GNU libc.

To use another one, add for example `-f Dockerfile.alpine -t ferric:3-alpine` to the build.

## Images with FIPS-certified cryptography

To build an image with FIPS-certified cryptography, pass the `FIPS=1` build argument:

```sh
docker build --build-arg FIPS=1 -t ferric:3-fips .
docker run --name myferric -d -p 80:80 --restart=always ferric:3-fips
```

FIPS images restrict cryptography to FIPS-approved algorithms:

- OCSP stapling, TLS cipher suites, and key exchange groups are filtered.
- HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, scrypt, and bcrypt are rejected.

> [!note]
> Use a FIPS image when you must run Ferric in a FIPS-compliant environment. Standard images support more algorithms and are not FIPS-certified.
