# Configuration

jumpd reads one YAML file, named with `-config`. The container image looks for
`/etc/jumpd/jumpd.yml`.

```yaml
listen: ":22"
host_key: /var/lib/jumpd/host_ed25519

destinations:
  lab:
    - lab1.example.net:22
    - 192.0.2.10:22
  v6:
    - "[2001:db8::1]:22"

users:
  alice:
    keys:
      - ssh-ed25519 AAAA... alice@laptop
      - ssh-ed25519 AAAA... alice@desktop
    destinations: [lab, v6]
  bob:
    keys:
      - ssh-ed25519 AAAA... bob@laptop
    destinations: [lab]
```

Unknown and repeated keys are errors, so a typo stops the file loading rather
than being ignored.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:22` | Address to accept connections on |
| `host_key` | `/var/lib/jumpd/host_ed25519` | The server's private key |
| `destinations` | none | Named lists of `host:port` |
| `users` | none | Who may log in, keyed by user name |

A change to `listen` or `host_key` needs a restart. Everything else can be
[reloaded](operations.md#reloading).

### Host key

If the file does not exist, jumpd creates an ed25519 key there. The directory
must already exist. An existing file is never replaced, even if it cannot be
read. Clients remember this key, so keep it across upgrades.

You may supply your own key without a passphrase. An RSA key will only sign
with SHA-256 or SHA-512.

### Destinations

A destination is a host and a numeric port. It is compared **as text** with
what the client asks for, before any name lookup, so `lab1`,
`lab1.example.net` and its address are three different destinations. List each
form that users type. IPv6 addresses are written in brackets.

jumpd resolves names itself, with the DNS configuration of the machine or
container it runs in. An allowed name goes wherever that DNS says.

There are no wildcards or address ranges.

### Users

A user name matches `^[a-z_][a-z0-9_-]{0,31}$`. It need not exist on any
system.

`keys` are `authorized_keys` lines. Certificates and options such as `from=`
or `command=` are rejected, because jumpd would not enforce them. RSA keys
work with SHA-256 or SHA-512 signatures, not `ssh-rsa`.

`destinations` names lists from the top level. A user with none can log in but
reach nothing.

## Client setup

For one connection:

```sh
ssh -J alice@jump.example.net alice@lab1.example.net
```

To make it permanent, and to choose the key used for the jump host, put it in
`~/.ssh/config`:

```
Host jump
    HostName jump.example.net
    User alice
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Host lab1.example.net
    ProxyJump jump
```

The destination jumpd sees is the `HostName` and port the client uses for the
final host, so that is what must be listed.

The session to the final host is encrypted end to end between your client and
that host. jumpd cannot read it, and the final host authenticates you itself.

The client needs to support AES-GCM, which is the only cipher family offered.
