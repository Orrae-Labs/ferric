---
title: "Migrating from Ferron 3 to Ferric 3"
description: "Move a Ferron 3 server to Ferric 3: what the new names are, how to move the files, and what to change in dashboards and backends."
---

Ferric is the new name of this fork of Ferron 3. The configuration syntax stays the same, but every name with `ferron` in it changed. Ferric does not read the old locations and does not accept the old names, so move the files before the first start.

## What has a new name

| Ferron 3                                                               | Ferric 3                                                               |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `ferron`, `ferron-fmt`, `ferron-passwd`, `ferron-precompress`, `ferron-serve` | `ferric`, `ferric-fmt`, `ferric-passwd`, `ferric-precompress`, `ferric-serve` |
| `ferron-kdl2ferron`                                                    | `ferric-kdl2ferric`                                                    |
| `/etc/ferron/ferron.conf`                                              | `/etc/ferric/ferric.conf`                                              |
| `./ferron.conf`, the configuration file without `-c`                   | `./ferric.conf`                                                        |
| `/var/lib/ferron`, `/var/log/ferron`, `/var/www/ferron`, `/run/ferron` | `/var/lib/ferric`, `/var/log/ferric`, `/var/www/ferric`, `/run/ferric` |
| `/var/cache/ferron-acme` in the Docker image                           | `/var/cache/ferric-acme`                                               |
| `ferron-acme` and `ferron-local-tls` in the data directory of the user | `ferric-acme` and `ferric-local-tls` |
| `C:\ProgramData\Ferron`                                                | `C:\ProgramData\Ferric`                                                |
| Service, user and group `ferron`                                       | Service, user and group `ferric`                                       |
| Packages `ferron3` and `ferron3-fips`                                  | Packages `ferric3` and `ferric3-fips`                                  |
| Files with the extension `.ferron`                                     | Files with the extension `.ferric`                                     |
| `--config-adapter ferronconf`                                          | `--config-adapter ferricconf`                                          |

These names in requests, responses and telemetry changed too:

| Ferron 3                                                           | Ferric 3                                       |
| ------------------------------------------------------------------ | ---------------------------------------------- |
| `Server: Ferron`                                                   | `Server: Ferric`                               |
| `X-Ferron-Trace-Id`, `X-Ferron-Trace-Reflect`                      | `X-Ferric-Trace-Id`, `X-Ferric-Trace-Reflect`  |
| `FerronCache` in `Cache-Status`                                    | `FerricCache`                                  |
| Cookie `ferron_sticky`, the default for session affinity           | Cookie `ferric_sticky`                         |
| `SERVER_SOFTWARE=Ferron` for CGI, SCGI and FastCGI                 | `SERVER_SOFTWARE=Ferric`                       |
| Metrics and attributes `ferron.*`, or `ferron_*` in Prometheus     | `ferric.*`, or `ferric_*` in Prometheus        |
| OTLP service name `ferron`, unless `service_name` sets another one | `ferric`                                       |
| Log targets such as `ferron-http-proxy`                            | Log targets such as `ferric-http-proxy`        |
| Redis key prefix `ferron:rl:`, the default for rate limits         | `ferric:rl:`                                   |
| `FERRON_DNS_*` variables for the program of the `command` DNS provider | `FERRIC_DNS_*`                             |

## Moving a Linux server

These steps are for a server that runs Ferron from a package or the installer, with systemd. The sites are down from step 2 to step 6.

1. Build the Ferric package or archive. See the installation page for [Debian/Ubuntu](/docs/installation/linux/debian-ubuntu), [RHEL/Fedora](/docs/installation/linux/rhel-fedora) or the [Linux installer](/docs/installation/linux/installer).

2. Stop Ferron, so that the ports are free:

   ```bash
   sudo systemctl disable --now ferron
   ```

3. Install Ferric, and stop it while you move the files:

   ```bash
   sudo apt install ./ferric3_<version>_amd64.deb
   sudo systemctl stop ferric
   ```

4. Copy the configuration and the state. The state directory can hold certificates, ACME accounts and the local CA, in folders that have the old name too:

   ```bash
   sudo cp -a /etc/ferron/. /etc/ferric/
   sudo mv /etc/ferric/ferron.conf /etc/ferric/ferric.conf
   sudo cp -a /var/lib/ferron/. /var/lib/ferric/
   for name in acme local-tls; do
       old=/var/lib/ferric/.local/share/ferron-$name
       if sudo test -d "$old"; then sudo mv -T "$old" "/var/lib/ferric/.local/share/ferric-$name"; fi
   done
   sudo cp -a /var/www/ferron/. /var/www/ferric/
   sudo chown -R ferric:ferric /var/lib/ferric /var/www/ferric
   ```

   Files that only the `ferron` user can read, such as private keys, need the new owner too. Look for them with `sudo find /etc -user ferron -o -group ferron`.

5. Find the old name in the configuration, and change the paths and names from the tables above:

   ```bash
   sudo grep -rn -i ferron /etc/ferric
   ```

   A path to a certificate or to an ACME `cache` that still has the old name keeps working only while the `ferric` user can read the old directory.

6. Check the configuration as the user of the service, and start Ferric:

   ```bash
   sudo -u ferric ferric validate -c /etc/ferric/ferric.conf
   sudo systemctl enable --now ferric
   ```

7. When all sites work, remove the old package. `apt purge` also deletes `/etc/ferron`, `/var/lib/ferron` and `/var/log/ferron`, so keep a backup first.

## Moving a Docker container

Build the image as in [Installation via Docker](/docs/installation/docker). In the volumes of the container, change `/etc/ferron` to `/etc/ferric` and `/var/cache/ferron-acme` to `/var/cache/ferric-acme`. Without the ACME volume in its new place, the server requests new certificates, which can reach the rate limit of the certificate authority.

## After the move

- **Dashboards and alerts**: import `dashboards/ferric-3-reference.json`, and rename the metrics in your own queries. An alert on an old name gets no data, and depending on the alerting system it then stays silent.
- **Several servers**: you can move a load balancer and its backends one after the other. TLS, client certificates and the `traceparent` header between them do not depend on the name.
- **Session affinity and rate limits**: with the default names, clients get a new sticky cookie, and the counters in Redis start at zero. To keep them, set the old cookie name or key prefix in the configuration.
- **Log rotation, monitoring and firewall tools**: update rules that name the old service, user, paths or log files, such as a Fail2ban jail.
