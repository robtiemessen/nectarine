<p align="center">
  <img src="assets/logo.svg" width="180" alt="Nectarine logo: a sliced nectarine with a keyhole for a pit">
</p>

<h1 align="center">Nectarine</h1>

<p align="center"><em>Looks sweet. Stays locked.</em></p>

A tiny honeypot container. It poses as common network services, refuses every
request, and logs who connected and what they tried as JSON lines, to stdout, a log
volume and optionally a syslog server.
On a network where nobody has a reason to connect to it, any `connect` event is
worth a look.

It is one static Go binary. No shell, file or real service sits behind the fake ones.

New here? Follow the [user guide](USER_GUIDE.md).

## Start

Download [docker-compose.yml](docker-compose.yml) and run:

```bash
docker compose up -d
```

Nothing is enabled by default, so the daemon only waits. To enable a protocol,
edit `docker-compose.yml`: set `ENABLE_<NAME>: "true"` and uncomment its port.
Then watch:

```bash
docker compose logs -f
```

```json
{"time":"…","level":"INFO","event":"auth","proto":"ssh","conn":"32b9349d","src_ip":"10.0.0.66","src_port":50663,"dst_port":22,"username":"root","password":"hunter2","method":"password","client":"SSH-2.0-OpenSSH_10.3"}
```

## Images

Ready-made for amd64 and arm64 at `ghcr.io/robtiemessen/nectarine`:

| Tag | Base | Choose it for |
|---|---|---|
| `latest`, `scratch` | none | smallest, nothing to exploit |
| `busybox` | `busybox:1.38-musl` | a small shell for debugging |
| `alpine` | `alpine:3.25` | a shell and `apk` |

Every change to `main` is tested and replaces these images. Older versions are
deleted, so pin a tag, not a digest. To build one yourself:

```bash
docker build --target busybox -t nectarine:busybox .
```

The default image is about 3 MB to download and 8 MB on disk. Busybox adds about
1 MB and Alpine about 4 MB to the download.

## Protocols

`<NAME>` below is the protocol name in upper case, as in `ENABLE_SMTP`.

| Protocol | Default port | Poses as | Refuses with |
|---|---|---|---|
| `http`, `https` | 80, 443 | Apache 2.4.58 | 403 |
| `ssh` | 22 | OpenSSH 9.6p1 | permission denied |
| `sftp` | 2222 | ProFTPD mod_sftp | permission denied |
| `ftp`, `ftps` | 21, 990 | vsFTPd 3.0.5 | 530 login incorrect |
| `telnet` | 23 | Ubuntu 24.04 login | login incorrect |
| `smtp`, `smtps` | 25+587, 465 | Exim 4.97 | 535 bad login, 550 relay not permitted |
| `pop3`, `pop3s` | 110, 995 | Dovecot | authentication failed |
| `imap`, `imaps` | 143, 993 | Dovecot | authentication failed |
| `finger` | 79 | fingerd | no such user |
| `irc`, `ircs` | 6667, 6697 | InspIRCd 3 | 464 password incorrect |
| `ldap`, `ldaps` | 389, 636 | OpenLDAP | 49 invalid credentials |
| `sip`, `sips` | 5060 TCP+UDP, 5061 | Asterisk 20.6.0 | 401, then 403 |
| `rtsp` | 554 | GStreamer | 401 |
| `mysql` | 3306 | MySQL 8.0.39 | 1045 access denied |
| `postgres` | 5432 | PostgreSQL | password authentication failed |
| `redis` | 6379 | Redis | NOAUTH / WRONGPASS |
| `vnc` | 5900 | RFB 3.8 | authentication failed |
| `tcplog` | 135,139,445,1433,3389 | nothing | logs the first bytes and closes |
| `udplog` | 69,123,161,1900 | nothing | logs, never answers |

SDP is a message format, not a service with a port. It is logged from the SIP
calls that carry it. FTP, SMTP, POP3, IMAP, LDAP and PostgreSQL also support
STARTTLS or their equivalent. Dovecot, OpenLDAP, PostgreSQL and Redis do not
reveal a version before login, so neither do their imitations.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SERVER_NAME` | container hostname | hostname in banners and certificates |
| `ENABLE_<NAME>` | `false` | turn a protocol on |
| `<NAME>_PORT` | see above | port, or a comma-separated list |
| `<NAME>_BANNER` | see above | software name and version (no effect on finger, ldap, postgres, redis, tcplog, udplog) |
| `BIND_ADDRESS` | all | address to listen on |
| `LOG_CREDENTIALS` | `true` | `false` hides passwords and HTTP bodies |
| `FAIL_DELAY` | `1s` | pause before refusing a login |
| `CONN_TIMEOUT` | `2m` | longest a connection may last |
| `MAX_CONNS` | `512` | most connections at once; more are logged and dropped |
| `DATA_DIR` | `/data` | certificates and SSH host key |
| `LOG_FILE` | none; `/logs/nectarine.log` in compose | also log to this file |
| `LOG_MAX_SIZE_MB` | `10` | start a new file at this size |
| `LOG_MAX_FILES` | `10` | files to keep, including the current one |
| `SYSLOG_ADDRESS` | none | also log to `udp://host:514`, `tcp://host:601` or `tls://host:6514` |
| `SYSLOG_FACILITY` | `local0` | `user`, `daemon`, `auth`, `authpriv` or `local0` to `local7` |
| `SYSLOG_CA_FILE` | system CAs | CA that signed the syslog server's certificate |
| `TLS_MODE` | `selfsigned` | `selfsigned`, `letsencrypt` or `file` |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | | PEM files for `file`; reread every 12 hours |
| `LETSENCRYPT_EMAIL` | | optional contact address |
| `ACME_DIRECTORY` | Let's Encrypt | another ACME server, such as LE staging |
| `ACME_CA_FILE` | | CA that signed a private ACME server's certificate |

## Let's Encrypt

```yaml
SERVER_NAME: srv01.example.com
TLS_MODE: letsencrypt
ENABLE_HTTP: "true"
```

- Setting this mode accepts the Let's Encrypt terms of service.
- Let's Encrypt must reach `SERVER_NAME` from the internet, on public port 80
  (with `http` enabled) or 443 (with `https` enabled).
- For a honeypot that is only reachable internally, get a certificate elsewhere,
  for example with a DNS challenge, and use `TLS_MODE: file`.
- The hostname becomes public in certificate transparency logs, which attracts scanners.
- A self-signed certificate is served until the real one arrives. Failures are
  logged as `certificate_failed` and retried every hour.
- While testing, set `ACME_DIRECTORY` to
  `https://acme-staging-v02.api.letsencrypt.org/directory` to spare the rate limits.

## Syslog

Messages follow RFC 5424, with the JSON line as the message, `nectarine` as the
program name and `SERVER_NAME` as the host. TCP and TLS use octet counting
(RFC 6587, RFC 5425), which rsyslog and syslog-ng's `syslog()` source accept.

If the server is unreachable, up to 1000 lines are kept and sent later; anything
beyond that is missing from syslog only. UDP cannot detect most losses and cuts
messages at 8 KB, so prefer TCP or TLS. Only TLS hides the logged passwords from
others on the network. Problems are reported on stdout as `syslog_failed` and
`syslog_recovered`.

## Before you rely on it

- **Source addresses.** Docker Desktop and rootless Docker can replace the
  scanner's address with a gateway address. Run on a Linux host with regular
  Docker, and check it by connecting from another machine.
- **Host networking.** With `network_mode: host`, ports below 1024 also need
  `user: "0:0"` and `cap_add: [NET_BIND_SERVICE]`.
- **Logs contain passwords**, possibly a colleague's real one after a mistyped
  hostname. Restrict access to the logs or set `LOG_CREDENTIALS: "false"`.
- **It fools scanners, not careful people.** Banners are convincing, but TLS and
  SSH fingerprints are those of Go.
- Give it its own host or VLAN without access to anything valuable.

## Test

```bash
go test -race ./...
```

## License

[MIT](LICENSE). The compiled program includes Go code under a BSD license, see
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES). The images carry both files in
`/usr/share/licenses/nectarine/`.
