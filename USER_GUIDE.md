<p align="center">
  <img src="assets/logo.svg" width="110" alt="Nectarine logo">
</p>

# Nectarine user guide

Nectarine is a decoy for your network. It pretends to be ordinary servers (a web
server, a mail server, SSH and so on), turns every visitor away, and writes down
who they were and what they tried.

Nobody has a legitimate reason to connect to it. If something does, it is either
a scan you know about or something you should look into.

- [What you need](#what-you-need)
- [Set up your first decoy](#set-up-your-first-decoy)
- [Choose what to imitate](#choose-what-to-imitate)
- [Change the hostname, ports and versions](#change-the-hostname-ports-and-versions)
- [Use a valid certificate](#use-a-valid-certificate)
- [Read the logs](#read-the-logs)
- [Keep and forward the logs](#keep-and-forward-the-logs)
- [When something shows up](#when-something-shows-up)
- [Update, stop and remove](#update-stop-and-remove)
- [Troubleshooting](#troubleshooting)

## What you need

- A Linux machine with Docker and Docker Compose. Docker Desktop on Mac or
  Windows is fine for trying it out, but may hide the visitor's real IP address.
- Preferably a machine or network segment with no access to anything valuable.
- Permission to run it, if the network is not your own. The logs contain IP
  addresses and passwords, so privacy rules may apply.

## Set up your first decoy

This example imitates a web server.

1. Download [docker-compose.yml](docker-compose.yml), open it and set the name your decoy should go by:

   ```yaml
   SERVER_NAME: files01.example.com
   ```

2. Turn on HTTP by changing `"false"` to `"true"`:

   ```yaml
   ENABLE_HTTP: "true"
   ```

3. Further down, uncomment `ports:` and the line for HTTP:

   ```yaml
   ports:
     - "80:80"
   ```

4. Start it from the folder that holds `docker-compose.yml`:

   ```bash
   docker compose up -d
   ```

5. From **another computer**, open `http://<address of the machine>/`. You should
   see a "Forbidden" page.

6. Check that the visit was recorded:

   ```bash
   docker compose logs
   ```

   Look for a `request` line. Its `src_ip` should be the address of the computer
   you used. If it is not, see [Troubleshooting](#troubleshooting).

## Choose what to imitate

Everything is off until you turn it on. Each service always takes two changes in
`docker-compose.yml`: set `ENABLE_<NAME>` to `"true"`, and uncomment its port.
Then apply them:

```bash
docker compose up -d
```

A decoy is more believable when its services belong together:

| Pretend to be | Turn on |
|---|---|
| Web server | `HTTP`, `HTTPS`, `SSH` |
| Mail server | `SMTP`, `SMTPS`, `IMAP`, `IMAPS`, `POP3`, `POP3S` |
| File server | `FTP`, `SFTP`, `SSH` |
| Database server | `MYSQL`, `POSTGRES`, `REDIS`, `SSH` |
| Phone system | `SIP`, `SIPS`, `HTTP` |
| Directory server | `LDAP`, `LDAPS` |

`TCPLOG` and `UDPLOG` imitate nothing. They only record attempts on ports such
as Windows file sharing (445) and Remote Desktop (3389).

The [README](README.md#protocols) lists every service with its default port.

## Change the hostname, ports and versions

All of these go under `environment:` in `docker-compose.yml`.

**Hostname.** `SERVER_NAME` appears in greetings, error pages and certificates.

**Port.** The simplest way is to change the first number of a port line, which is
the one visitors connect to. This offers the fake web server on 8080:

```yaml
- "8080:80"
```

You can also change the port inside the container, or listen on several. The
port lines must then match:

```yaml
HTTP_PORT: "80,8080"
```

**Software name and version.** Set `<NAME>_BANNER`:

```yaml
HTTP_BANNER: nginx/1.24.0 (Ubuntu)
SSH_BANNER: SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
```

`SSH_BANNER` and `SFTP_BANNER` must start with `SSH-2.0-`. With `HTTP_BANNER`,
the page layout stays Apache's.

Other settings, such as time limits, are in the [README](README.md#settings).

## Use a valid certificate

By default, encrypted services use a self-signed certificate. That works, but
browsers warn about it.

### The decoy is reachable from the internet

Let's Encrypt can issue a free certificate. You need a hostname that points to
your public address, with port 80 or 443 forwarded to the decoy.

```yaml
SERVER_NAME: files01.example.com
TLS_MODE: letsencrypt
LETSENCRYPT_EMAIL: you@example.com
ENABLE_HTTP: "true"
```

For port 80, enable `HTTP`. For port 443, enable `HTTPS`. Using this mode accepts
the Let's Encrypt terms of service, and the hostname becomes publicly listed.

A log line with `"event":"certificate"` means it worked. Renewal is automatic.

### The decoy is only reachable internally

Let's Encrypt cannot reach it, so bring your own certificate. Put
`fullchain.pem` and `privkey.pem` in a folder named `certs` and add:

```yaml
environment:
  TLS_MODE: file
  TLS_CERT_FILE: /certs/fullchain.pem
  TLS_KEY_FILE: /certs/privkey.pem
volumes:
  - data:/data
  - ./certs:/certs:ro
```

The container runs as user 65532, which must be able to read both files.

## Read the logs

Follow activity live:

```bash
docker compose logs -f
```

Each line describes one event:

```json
{"time":"2026-12-27T13:44:06Z","level":"INFO","event":"auth","proto":"ssh","conn":"32b9349d","src_ip":"10.0.0.66","src_port":50663,"dst_port":22,"username":"root","password":"hunter2","method":"password"}
```

Here, `10.0.0.66` tried to log in over SSH as `root` with the password `hunter2`.

| Field | Meaning |
|---|---|
| `event` | what happened, see below |
| `proto` | the fake service |
| `src_ip` | where the visitor came from |
| `dst_port` | the port inside the container |
| `conn` | the same value on every line of one connection (absent for UDP) |

| Event | Meaning |
|---|---|
| `connect` | someone opened a connection; alone, usually a port scan |
| `auth` | a login attempt |
| `request`, `command`, `search` | what the visitor asked for |
| `relay` | an attempt to send mail through the fake mail server |
| `data`, `packet` | raw content received by `TCPLOG` or `UDPLOG` |
| `bad_request`, `tls_failed` | something that did not follow the protocol, common with scanners |
| `closed` | an SSH connection ended |
| `certificate`, `certificate_failed` | a certificate was loaded, or could not be |
| `idle` | nothing is enabled |

If you have [`jq`](https://jqlang.org), these are useful.

Visitors, busiest first:

```bash
docker compose logs --no-log-prefix --no-color | jq -r 'select(.src_ip) | .src_ip' | sort | uniq -c | sort -rn
```

Login attempts:

```bash
docker compose logs --no-log-prefix --no-color | jq -r 'select(.event=="auth") | [.time,.src_ip,.proto,.username,.password] | @tsv'
```

To keep passwords out of the logs, set `LOG_CREDENTIALS: "false"`.

## Keep and forward the logs

### Log files

`docker compose logs` starts empty again whenever the container is recreated, for
example after changing a setting. The same lines are therefore also written to a
volume named `logs`, which survives that. Copy the files to the current folder with:

```bash
docker compose cp nectarine:/logs ./nectarine-logs
```

The newest file is `nectarine.log`, followed by `nectarine.log.1` and so on. Ten
files of 10 MB are kept, after which the oldest is deleted. Change
`LOG_MAX_SIZE_MB` and `LOG_MAX_FILES` to keep more.

To have the files directly in a folder on the machine, create it, make it writable
for the container, and replace `logs:/logs` with `./logs:/logs`:

```bash
mkdir -p logs && sudo chown 65532:65532 logs
```

### Syslog

Nectarine can also send every line to a syslog server, such as rsyslog, a NAS or a
monitoring system. That server can then alert you, which Nectarine itself does not.
Set the address in `docker-compose.yml` and run `docker compose up -d`:

```yaml
SYSLOG_ADDRESS: tcp://192.0.2.10:601
```

| Start the address with | Use it when |
|---|---|
| `tls://` | the server supports it; the only option that is encrypted |
| `tcp://` | the network in between is trusted |
| `udp://` | the server supports nothing else; lines can get lost unnoticed |

Many servers listen for TCP on port 514 rather than 601, so check yours. The lines
arrive under the program name `nectarine`. For a `tls://` server with a private
certificate authority, mount its CA certificate and set `SYSLOG_CA_FILE`.

The logs contain passwords, so think about who can read them on that server.

## When something shows up

1. **Identify the source.** Look up `src_ip` in your router or DHCP list.
2. **Rule out the harmless.** Security scanners, monitoring, network inventory
   tools and curious colleagues all trigger it.
3. **Judge the behaviour.** A single `connect` may be chance. Many ports in a
   short time, or repeated `auth` events, is deliberate.
4. **Act on internal sources.** An unexplained internal address may be an
   infected device. Take it off the network and investigate it.
5. **Change exposed passwords.** If a real password from your organisation
   appears in the logs, change it everywhere it is used.
6. **Save the evidence** before old files are deleted:

   ```bash
   docker compose cp nectarine:/logs ./nectarine-evidence
   ```

On a decoy facing the internet, constant scanning is normal and rarely aimed at you.

## Update, stop and remove

Download the newest image and restart with it:

```bash
docker compose pull
```

```bash
docker compose up -d
```

Stop it, keeping certificates, keys and log files:

```bash
docker compose down
```

Remove it completely, **including** certificates, keys and log files:

```bash
docker compose down --volumes
```

## Troubleshooting

**Nothing answers.** Check that the service is enabled *and* its port line is
uncommented, then run `docker compose up -d`. A log line with `"event":"idle"`
means nothing is enabled. Also check the machine's firewall.

**"Port is already allocated" or "address already in use".** A real service is
using that port. For SSH, move the real one to another port first, and confirm you
can still log in there, or offer the fake one on another port with `"2022:22"`.

**The container keeps restarting.** Run `docker compose logs` and look for
`"event":"fatal"`. The `error` field names the setting to correct.

**Every visitor has the same address, such as `172.17.0.1`.** Docker is hiding the
real one. This happens with Docker Desktop and rootless Docker. Use regular Docker
on Linux.

**`certificate_failed` with Let's Encrypt.** Check that the hostname points to your
public address and that port 80 or 443 is reachable from outside. It retries every
hour; restarting retries at once, but frequent retries can hit Let's Encrypt's limits.
Meanwhile the self-signed certificate is used.

**`not_persisted`.** The container cannot write to `/data`. If you replaced the
`data` volume with a folder, make it writable for user 65532:

```bash
sudo chown 65532:65532 ./data
```

**Nothing arrives at the syslog server.** Run `docker compose logs` and look for
`syslog_failed`, which gives the reason. With `udp://` there may be no error at all,
so check the address, port and firewall, or try `tcp://`. Inside the container,
`localhost` is the container itself; use the machine's network address instead.

**The container stops with a `LOG_FILE` error.** It cannot write to `/logs`. If you
use a folder of your own, make it writable as shown under [Log files](#log-files).

**You need a shell inside the container.** The default image has none. In
`docker-compose.yml`, change `nectarine:latest` to `nectarine:busybox`, then run
`docker compose up -d`.
