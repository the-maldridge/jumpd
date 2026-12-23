# How jumpd works, and what it relies on

jumpd is an SSH jump host. A user logs in with a public key, and the only thing the login grants is TCP forwarding to the destinations listed for that user, which is what `ssh -J` and `ssh -W` use.

This document follows a connection from the internet to an internal host, and at each step says whether the work is done by the `golang.org/x/crypto/ssh` library, by the Go standard library, or by jumpd's own code. Library behavior was checked against x/crypto v0.62.0 and Go 1.27.5.

## Summary

The library does all the cryptography and speaks the SSH protocol. jumpd decides who gets in, where they may go, and how much they may consume. jumpd also works around one library defect, and that workaround is the one place where custom code parses bytes from the network.

| Concern | Done by |
|---|---|
| Version exchange, key exchange, encryption, rekeying | library |
| Proving a client holds the private key for a public key | library |
| Deciding whether that public key may log in as that user | jumpd (`internal/users`) |
| Channel multiplexing and flow control | library |
| Deciding which channel types and destinations are allowed | jumpd (`internal/jump`) |
| Name resolution and TCP to the destination | Go standard library |
| Limits, timeouts, keepalives, revocation | jumpd |
| Parsing the configuration | goccy/go-yaml, with jumpd validating the result |
| Host key format and signing | library; jumpd creates and loads the file |

## The network path

This is the intended deployment. It has not been deployed or tested in this form.

```mermaid
flowchart LR
    C[ssh client] -->|TCP 22| R[router: dst-nat]
    R -->|DMZ VLAN| J[jumpd container]
    J -->|DNS query| D[router DNS]
    J -->|TCP| T[internal host]
```

* The router rewrites only the destination address of inbound connections, so jumpd should see each client's real source address. The login limits depend on this. Behind a proxy or Docker's published ports, clients may all appear as one address.
* The router's zone rules currently let the DMZ open connections to the management and residential networks, but not to the services network. The router's rules bound what jumpd can reach no matter what its configuration says.
* The client never resolves the destination name. jumpd does, using the DNS server configured for its container.

## The life of a connection

```mermaid
sequenceDiagram
    participant C as client
    participant J as jumpd
    participant L as x/crypto/ssh
    participant T as destination
    C->>J: TCP connect
    J->>J: claim a login slot, start 30s deadline
    J->>L: NewServerConn(guarded connection)
    C->>L: version, key exchange
    C->>L: public key
    L->>J: PublicKeyCallback(user, key)
    J-->>L: allow or deny
    C->>L: signature
    L->>L: verify signature
    L-->>J: connection, channels, requests
    J->>J: per-user limit, record session, recheck key
    C->>L: open direct-tcpip(host, port)
    L-->>J: new channel
    J->>J: forward limit, destination allowed?
    J->>T: dial (resolves the name)
    J->>L: accept channel
    C->>T: bytes copied both ways
```

### 1. Accept (`jump.Server.Serve`, `pending.go`) — jumpd

* A failed `Accept` is retried with backoff. Only a closed listener stops the server.
* Each source (an IPv4 address, or an IPv6 /64) may have 10 connections waiting to log in.
* Strangers share 128 slots. When they are full, the oldest is closed to admit the newest.
* Sources that have logged in before have 64 separate slots that strangers cannot take. jumpd remembers 256 of them, in memory only.
* A connection has 30 seconds to log in.

### 2. Guard (`guard.go`) — jumpd, working around the library

Before login, jumpd passes the library a wrapped `net.Conn` that follows packet boundaries in what the client sends. It requires the stream to start with `SSH-`, and closes the connection if the client sends more than 16 encrypted packets before logging in.

This exists because of [golang/go#84167](https://github.com/golang/go/issues/84167). The library's connection reader puts packets on a 16 entry queue. If the connection fails while more are unread, the reader blocks for good, and closing the connection does not free it. Without the guard, anyone who can reach the port can leak memory without logging in.

The guard depends on:

* **Packet lengths being readable.** So jumpd offers only `aes128-gcm@openssh.com` and `aes256-gcm@openssh.com`, which send the length in the clear.
* **Agreeing with the library about where packets start.** A disagreement disables the guard silently. This has happened once: the library skips lines before the version line, the guard did not, and one extra line restored the leak. jumpd now refuses such lines.
* **The queue holding 16 packets.** This is an unexported constant (`chanSize`). `TestNoLeakFromFailedLogin` would catch a change to it.

A client may offer up to 11 unlisted keys before the right one and still log in. The limit that stops a twelfth is the library's authentication attempt limit, not the guard.

### 3. Version and key exchange — library

jumpd supplies the host key and narrows what may be negotiated:

* **Ciphers:** AES-GCM only, for the guard.
* **Key exchange:** the library's default list, less what the library calls insecure, which removes `diffie-hellman-group14-sha1`.
* **User signatures:** the library's supported list, which leaves out `ssh-rsa` (SHA-1). RSA keys still work with SHA-256 or SHA-512.
* **Host key:** an RSA key supplied by the operator signs only with SHA-256 or SHA-512.

Both lists are derived from the library's rather than copied, so an upgrade that adds an algorithm or condemns one takes effect. MACs are left at the default, which includes SHA-1; AES-GCM does not use them.

`hostkey.Load` (jumpd) reads the key file, or creates an ed25519 key if there is none. It never replaces a file that exists.

### 4. Authentication — library, with jumpd's decision

jumpd configures one method, public key. There is no password, keyboard-interactive or anonymous login.

| Step | Done by |
|---|---|
| Read the request, check the key algorithm is accepted | library |
| Ask whether this key may log in as this user | library calls jumpd's `PublicKeyCallback` |
| Answer from the current configuration | jumpd, `users.Store.Check` |
| Check the signature algorithm is accepted | library, against jumpd's list |
| Verify the signature over the session ID | library |
| Count failures, disconnect after 6 | library (`MaxAuthTries`) |

A signature that does not verify ends the connection.

**The callback does not mean the client is authenticated.** It runs when a client merely asks whether a public key would be accepted, and public keys are not secret. So the callback changes no state. It returns the key inside `Permissions`, and jumpd reads it back only from a connection that completed authentication.

`Check` compares the key byte for byte with those listed for the user. It gives the same error for an unknown user and a wrong key. Certificates and keys with options are rejected when the configuration loads, because this comparison would ignore their restrictions.

### 5. After login (`jump.Server.handle`) — jumpd

In order:

1. Trust the source address for future login slots, and remove the deadline.
2. Refuse the connection if the user already has 32.
3. Record the session, so a later reload can find it.
4. Check the key again, in case it was removed during login.
5. Discard all global requests. This refuses remote forwarding (`ssh -R`).
6. Start a keepalive: every 30 seconds, and drop a client that does not answer within 60.

**A connection that jumpd drops here must still have its queues drained** (`refuse`). The library stops reading, and leaks, if what it has queued is never taken. This is the same defect seen from the server's side of the API.

### 6. Channel open — library delivers, jumpd decides

* Any type other than `direct-tcpip` is rejected, so there is no shell, exec, sftp, agent or X11 forwarding. None of these is implemented, so there is nothing to switch off.
* A connection may have 16 forwards, including ones still dialing.
* jumpd decodes the requested host and port with `ssh.Unmarshal` (RFC 4254 section 7.2), joins them with `net.JoinHostPort`, and looks the string up in the user's destinations.

The match is on the exact string, before any name resolution. `host`, `host.example.net` and its address are three different destinations. An allowed name goes wherever DNS says it does.

### 7. Forwarding (`jump.Server.forward`) — Go standard library for TCP, library for the channel

* Dialing has a 10 second limit, and is cancelled if the client disconnects.
* After dialing, the destination is checked again, in case it was removed meanwhile.
* Bytes are copied with `io.Copy`. Flow control toward the client is the library's channel window of 2 MiB.
* Extended data (stderr) has no meaning on a forward. jumpd reads and discards it, or the library would keep it.
* A half close is passed through in both directions.
* When the channel closes or the connection is lost, the destination is closed, after up to 10 seconds to write what has already arrived.

### 8. Reload and revocation (`cmd/jumpd`, `revoke.go`) — jumpd

On SIGHUP the file is loaded and validated. If it fails, the running configuration stays. Otherwise all users are replaced at once, and then:

* a connection whose key is no longer listed for its user is closed;
* a forward to a destination its user has lost is closed.

The library has no notion of revocation. Without this step a removed key would keep its session for as long as it liked.

`listen` and `host_key` need a restart.

## Library behavior jumpd depends on

If any of these changes in an x/crypto upgrade, jumpd could be wrong without failing to compile.

| Assumption | If it were false | Checked by |
|---|---|---|
| A signature is verified before `NewServerConn` succeeds | anyone knowing a public key could log in | `TestSignatureRequired` |
| Nothing but public key is accepted when only that callback is set | another way in | `TestOnlyPublicKeys` |
| `PublicKeyCallback`'s `Permissions` belong to the key that authenticated | revocation could check the wrong key | `TestRecheckUsesAuthenticatedKey` |
| Channels are only delivered after authentication | forwarding without login | `TestLoginRefused`, indirectly |
| Global requests answered with failure do not open listeners | remote forwarding | `TestForwarding` |
| The connection reader queues 16 packets | the guard's limit is wrong | `TestNoLeakFromFailedLogin` |
| Version lines are parsed as the guard expects | the guard is bypassed | `TestNoLeakBehindPreamble`, `TestLoginPacketLimit` |
| AES-GCM sends lengths in the clear | the guard loses count | `TestNoLeakFromFailedLogin` |
| A channel's request stream ends when the channel closes | destinations held open | `TestClosedChannelReleasesForward` |
| Reading stderr returns window to the sender | memory held per channel | `TestExtendedDataIsDiscarded` |
| The insecure algorithm list names what is weak | a weak algorithm is offered | `TestOldKeyExchangeRefused`, `TestSHA1SignatureRefused` |
| Packets are at most 256 KiB | larger memory use per connection | not tested |

## Custom code, by file

| File | What it does | Parses network input itself? |
|---|---|---|
| `cmd/jumpd/main.go` | startup and reload | no |
| `internal/config` | strict YAML, validation | no (operator input) |
| `internal/users` | who may log in, and where they may go | no |
| `internal/hostkey` | create or load the host key | no |
| `internal/jump/guard.go` | the pre-login packet limit | **yes: packet framing** |
| `internal/jump/jump.go` | accept, limits, channels, forwarding, keepalive | only the destination, using `ssh.Unmarshal` |
| `internal/jump/pending.go` | login slots | no |
| `internal/jump/revoke.go` | closing what is no longer allowed | no |

## Known weaknesses

* **A holder of a listed key can still trigger the library leak**, by breaking the protocol after logging in. The guard stops at login. `TestNoLeakFromBrokenSession` reports this and is skipped while it happens.
* **A new address can be locked out** by a fast enough flood from many addresses. After a restart every address is new.
* **A key holder can probably use a lot of memory** by sending very small packets to a destination that does not read. The library's window counts bytes, not packets. This was measured for stderr, which jumpd now discards, but not for ordinary data.
* **Limits are per user name**, and are constants in the code.
* **The container runs as root**, so that it can listen on port 22.

Running the container with a memory limit and automatic restart contains the first and third.

## When upgrading

1. Run `go test -race ./...`.
2. Run `govulncheck ./...`.
3. If `TestNoLeakFromBrokenSession` passes instead of being skipped, the library defect is fixed. Delete `guard.go`, the cipher restriction in `jump.New` and the guard's tests, keeping the leak tests.
4. Otherwise, check that `chanSize` is still 16 and that version parsing has not changed.
