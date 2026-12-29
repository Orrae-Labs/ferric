---
title: Installation via Docker
description: "Run Ferric in Docker or Docker Compose: pull the image, start a container, verify, manage containers, and see image tags."
---

Ferric ships as a Docker image for containerized deployments.

## Prerequisites

- Docker on the host. See the official [Docker installation guide](https://docs.docker.com/get-started/get-docker/) if you need it.
- Internet access to pull the Ferric image.

## Installation steps

### 1. Pull the Ferric Docker image

```sh
docker pull ferronserver/ferron:3
```

### 2. Run the Ferric container

```sh
docker run --name myferric -d -p 80:80 --restart=always ferronserver/ferron:3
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
- `/usr/local/bin/ferric-kdl2ferric`: configuration conversion tool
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

Start it again:

```sh
docker start myferric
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

## Using Ferric with Docker Compose

Define a Ferric service in `docker-compose.yml`:

```yaml
services:
  ferric:
    image: ferronserver/ferron:3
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
    image: ferronserver/ferron:3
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

## Ferric image tags

The Ferric 3 image has these tags:

- `3`: Distroless base, statically linked binaries.
- `3-alpine`: Alpine Linux base, statically linked binaries.
- `3-debian`: Debian GNU/Linux base, dynamically linked binaries that need GNU libc.

## Images with FIPS-certified cryptography

FIPS-certified image variants use the same base images with a `-fips` suffix:

- `3-fips`
- `3-alpine-fips`
- `3-debian-fips`

Pull and run them the same way:

```sh
docker pull ferronserver/ferron:3-fips
docker run --name myferric -d -p 80:80 --restart=always ferronserver/ferron:3-fips
```

FIPS images restrict cryptography to FIPS-approved algorithms:

- OCSP stapling, TLS cipher suites, and key exchange groups are filtered.
- HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, scrypt, and bcrypt are rejected.

To build a FIPS image yourself, pass the `FIPS=1` build argument:

```sh
docker build --build-arg FIPS=1 -t ferronserver/ferron:3-fips .
```

> [!note]
> Use a FIPS image when you must run Ferric in a FIPS-compliant environment. Standard images support more algorithms and are not FIPS-certified.
