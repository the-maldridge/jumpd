# Running jumpd

## Container

```sh
docker run -d --name jumpd --restart unless-stopped --memory 256m \
  -p 22:22 \
  -v /srv/jumpd/etc:/etc/jumpd:ro \
  -v jumpd-data:/var/lib/jumpd \
  ghcr.io/the-maldridge/jumpd:latest
```

* Put `jumpd.yml` in the directory mounted at `/etc/jumpd`. Mount the
  directory rather than the file: many editors replace a file when saving, and
  a container keeps seeing the old one.
* Keep `/var/lib/jumpd`. It holds the host key.
* Set a memory limit and a restart policy. Both contain the
  [known weaknesses](design.md#known-weaknesses).
* The image contains only jumpd and runs as root, so that it can listen on
  port 22.

`256m` is a starting point, not a measured requirement.

## Binary

Download the binary for your architecture and `SHA256SUMS` from the release,
then:

```sh
sha256sum --ignore-missing -c SHA256SUMS
install -m 755 jumpd-linux-amd64 /usr/local/bin/jumpd
mkdir -p /etc/jumpd /var/lib/jumpd
jumpd -config /etc/jumpd/jumpd.yml
```

Run it under your service manager, which should restart it when it exits. To
listen on port 22 without being root it needs `CAP_NET_BIND_SERVICE`.

## Networking

jumpd limits connections that have not logged in by source address, so it
should see the real address of each client. Docker's published ports and
proxies can make every client appear as one address, and then a few
connections that never log in lock everyone else out. The `login` lines in the
log show the addresses jumpd sees. If they are not your clients' own, give the
container its own address, or use host networking with `listen` set to a free
port.

Firewall what jumpd can reach as well. Its configuration limits what users may
ask for, and the network limits what happens if jumpd itself is wrong.

## The host key

Before telling users to connect, get the fingerprint over a path you trust,
for example on the server itself:

```sh
ssh-keyscan -p 22 localhost | ssh-keygen -lf -
```

jumpd logs `login failed` for the scan, which is expected.

## Reloading

Send `SIGHUP` to reload users and destinations:

```sh
docker kill --signal HUP jumpd
```

A file that does not load is logged, and the running configuration stays.
After a successful reload jumpd closes connections whose key is no longer
listed, and forwards to destinations their user has lost. To remove someone's
access, edit the file, reload, and check the log for `reloaded`.

## Logs

jumpd logs to standard error.

| Message | Meaning |
|---|---|
| `listening` | started, with the number of users |
| `login` | a user logged in, with the key's fingerprint |
| `login failed` | a connection ended before logging in |
| `forwarding` | a forward was opened |
| `destination refused` | the user asked for something not listed |
| `connect failed` | the destination is listed but could not be reached |
| `too many connections for user` | the per-user limit was reached |
| `client stopped responding` | a keepalive went unanswered |
| `reloaded` | the new configuration is in effect |
| `reload failed, keeping the previous configuration` | it is not |
| `access revoked`, `destination revoked` | closed by a reload |
| `accept failed, retrying` | often a lack of file descriptors |

## Limits

These are fixed in the code.

| Limit | Value |
|---|---|
| Connections waiting to log in, per IPv4 address or IPv6 /64 | 10 |
| Waiting to log in, addresses that have not logged in before | 128 |
| Waiting to log in, addresses that have | 64 |
| Time allowed to log in | 30 seconds |
| Logged in connections per user | 32 |
| Forwards per connection | 16 |
| Time allowed to reach a destination | 10 seconds |
| Keepalive | every 30 seconds, 60 to answer |

When a pool of waiting connections is full, its oldest is closed. The memory
of which addresses have logged in is lost on restart.

## Troubleshooting

**`Permission denied (publickey)`** The user name or key is not listed, or the
client is signing with `ssh-rsa`. jumpd does not say which. A client holding
many keys may run out of attempts before reaching the right one, so set
`IdentitiesOnly yes` and `IdentityFile`.

**`open failed: administratively prohibited: destination not allowed`** The
host and port must match a listed destination exactly. The `destination
refused` log line shows what was asked for.

**`open failed: connect failed: connect failed`** jumpd could not resolve or reach the
destination. Check DNS and firewall rules from where jumpd runs.

**The host key changed** `/var/lib/jumpd` was not kept. Restore the old key
if you have it.
