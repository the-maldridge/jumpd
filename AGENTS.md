# jumpd

An SSH jump host in Go: public-key login, and the only thing a login grants is `direct-tcpip`
forwarding to listed destinations (what `ssh -J` / `ssh -W` use). No shell, exec, sftp, agent or
remote forwarding exists to switch off — it is simply not implemented.

Module is named `jumpd` (not a domain path); everything but `cmd/jumpd` lives under `internal/`, so
tests inside `internal/jump` are white-box and can touch unexported fields.

`docs/design.md` is the authoritative prose: it separates what `golang.org/x/crypto/ssh` does from
what jumpd does, and maps each library assumption to the test that guards it. Read it before
changing `internal/jump`. `README.md`, `docs/configuration.md` and `docs/operations.md` are for
people running jumpd.

## Commands

```sh
go test -race ./...                      # the project's test command; ~13s
go test -race -run TestForwarding ./internal/jump/
go vet ./...                             # clean
gofmt -l .                               # clean
go build ./cmd/jumpd
./jumpd -config FILE                     # also: kill -HUP <pid> to reload users/destinations
```

- CI also runs these, without needing them installed. Run them before calling a change done:
  `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`,
  `go run honnef.co/go/tools/cmd/staticcheck@latest ./...` and
  `go run github.com/securego/gosec/v2/cmd/gosec@latest -quiet ./...`.
- There is no Makefile, linter config or example config file. The config format is shown in
  `docs/configuration.md` and in the package comment of `internal/config/config.go`.
- Local runs need overrides: the defaults are `listen: ":22"` and
  `host_key: /var/lib/jumpd/host_ed25519` (set in `config.Load`), so set a high port and a writable
  `host_key` path. A missing host key file is created as ed25519 (mode 0600) on first start; an
  existing file is never replaced, even if unparsable.
- `Dockerfile` builds a static `scratch` image that runs as root (needed for port 22) and expects
  `/etc/jumpd/jumpd.yml`, which is **not** in the image — it must be mounted.

## CI and releases

`.github/workflows/ci.yml` runs on pushes to `master` and on pull requests: gofmt, vet, the tests
with `-race`, the three scanners, and an amd64 and arm64 image build. The scanners are deliberately
unpinned, so a new finding can fail a commit that passed before.

`release.yml` runs on `v*` tags. It repeats CI, then publishes a multi-arch image to GHCR and a
GitHub release. A tag containing `-` is a prerelease and does not move `latest`. The release takes
its binaries from the `bin` target of the `Dockerfile`, at `bin/linux_<arch>/jumpd`, so keep that
target and keep the build free of cgo, which is what lets it cross-compile.

## Architecture

`cmd/jumpd/main.go` is thin: `config.Load` → `users.New` → `hostkey.Load` → `jump.New` → `Serve`.
On SIGHUP, `reload` does `config.Load` → `store.Update` → `srv.Recheck()` — that order matters, the
policy must change before revocation looks at sessions. A config that fails to load leaves the
running one in place; `listen` and `host_key` changes are only logged as "need a restart".

The whole server is `internal/jump`, with a `handle` goroutine per connection:

1. `Serve` accepts (transient accept errors retry with capped backoff; only `net.ErrClosed` stops).
2. `pending.add` (`pending.go`) hands out a pre-login slot: 10 per source, 128 strangers, 64 slots
   for sources that have logged in before, oldest closed when a pool is full.
3. `handle` sets a 30s login deadline, wraps the conn in `guard`, calls
   `ssh.NewServerConn`, then in order: trust the source, per-user connection limit, `track` the
   session, re-check the key, `ssh.DiscardRequests` (this is what refuses `ssh -R`), keepalive.
4. The channel loop accepts only `direct-tcpip` and hands each to `forward` with a bounded slot.
5. `forward` checks the destination, dials (10s, cancelled with the connection),
   accepts the channel, re-checks the destination, then `io.Copy` both ways with half-close
   propagation.

The seam between policy and mechanism is the `Policy` interface in `jump.go`: `Check(user, key)`
and `Allowed(user, dest)`. `users.Store` implements it in production; `oneUser`
(in `jump_test.go`) is the fake. Everything else about who-may-connect lives in `internal/users`
(and the byte-for-byte key comparison there).

## Gotchas

- **`guard.go` exists because of a library bug**, golang/go#84167: x/crypto leaks its connection
  reader (and everything it holds) if a connection fails with more than 16 packets unread, and
  closing does not free it. Three things follow, and they are load-bearing together: ciphers are
  restricted to AES-GCM (in `jump.New`) because the guard needs packet lengths in the clear;
  `maxLoginPackets = 16` (in `guard.go`) mirrors the library's *unexported* `chanSize`; and the
  guard rejects any byte before `SSH-`, because the library silently skips lines ahead of the
  version line and a parser disagreement about where packets start disables the guard without an
  error. Loosening any one of these re-opens an unauthenticated memory leak.
- **Never abandon a logged-in connection.** Drop it through `refuse()`: close,
  `ssh.DiscardRequests(reqs)`, and reject every queued new channel. Skipping the drain wedges the
  library's reader — the same defect seen from the server side of the API.
- **`PublicKeyCallback` does not mean the client authenticated.** It runs for keys a client merely
  offers, and public keys are not secret, so the callback must change no state. The key that
  actually authenticates is smuggled out in `Permissions.Extensions["key"]` and parsed back from the
  completed `ssh.Conn` (in `handle`). Revocation must use that key, never an offered one
  (`TestRecheckUsesAuthenticatedKey`).
- **Check the policy again after tracking.** `handle` re-checks the key and `forward` re-checks the
  destination *after* `track` / `trackForward` register them, because `Recheck` can only withdraw
  access to what it can see. Preserve that ordering when refactoring.
- **Destination matching is exact-string, before any name resolution.** jumpd builds
  `net.JoinHostPort(host, port)` from the wire request and looks that string up. `host`,
  `host.example.net`, and its IP are three different destinations, and an allowed name goes wherever
  DNS points. Because the wire format carries a bare IPv6 address and `JoinHostPort` re-adds
  brackets, IPv6 entries must be written bracketed in the config: `[2001:db8::1]:22`.
- **Limits have no config knobs.** They are constants at the top of `jump.go` and `pending.go` and unexported `Server`
  fields; tests shrink them (`s.maxConns`, `s.maxForwards`, `s.aliveInterval`, `s.aliveTimeout`,
  `s.pending.total`), so renaming those fields breaks tests. Limits are per user *name*.
- **Keys are compared as `key.Marshal()` bytes**, so certificates (expiry, principals) and
  authorized_keys options (`from=`, `command=`) would be silently ignored — config therefore rejects
  both at load time. Don't "improve" this by accepting them without implementing the semantics.
  Unknown user and wrong key both return `users.ErrDenied`, deliberately indistinguishable.
- **User names must match `^[a-z_][a-z0-9_-]{0,31}$`** (`validName` in `config.go`); destination *list* names are
  not validated at all.
- **Login-slot fairness depends on seeing the real client address.** `source()` groups an IPv4 or an
  IPv6 /64. Behind a proxy or Docker published ports every client is one source, and all of them
  together may have only 10 connections waiting to log in. The set of "known" sources is in memory only and is lost on restart.
- **`internal/jump` tests count goroutines process-wide** by scanning `runtime.Stack` output
  (`readLoops()` in `leak_test.go`, `forwarding()` in `dead_test.go`). There is no `t.Parallel`
  anywhere, and a new goroutine whose frame matches `jump.(*Server).forward(` or
  `(*handshakeTransport).readLoop(` changes those counts.
- **Tests are timing-based** (fixed sleeps, `eventually` with a 3s deadline), so prefer `-race` and
  expect the `jump` package to take ~13s. `TestNoLeakFromBrokenSession` currently **SKIPS** on Go
  1.27.5 / x/crypto v0.62.0; that is the expected result, it reports the still-unfixed post-login
  leak. If it ever passes, delete `guard.go`, the cipher restriction in `New`, and the guard's tests,
  keeping the leak tests (see "When upgrading" in `docs/design.md`).
- `connectFrom` dials from aliased loopback addresses (127.0.0.2, 127.0.0.3, …) to exercise
  per-source limits, and `blackhole` builds a raw `syscall` listener with a full accept queue, so the
  pending/trusted/forward tests assume Linux loopback behavior.
- **Anything a client controls must be clipped before it is logged** (`clip`, 256 bytes): the library
  quotes client-supplied bytes in its error strings, and `TestLogLinesAreBounded` fails if one failed
  login logs more than 2 KiB.
- **Algorithm lists come from the library's, not from literals.** `keyExchanges()` is the library
  default less `ssh.InsecureAlgorithms()`, and user signatures use `ssh.SupportedAlgorithms()`, which
  leaves out `ssh-rsa`. An RSA host key is restricted to SHA-2 in `hostkey.Load`. Writing the names
  out would stop upgrades from reaching jumpd.
- **Read and discard channel stderr** on a forward (in `forward`). Unread extended data is held by
  the library up to a whole 2 MiB window per channel.

## Testing patterns

- Stdlib `testing` only; table-driven with `map[string]…` of cases, subtests via `t.Run`.
- Fixture helpers are shared across files in `package jump`: `start` / `startWith` (tune limits),
  `listen`, `target` (echo), `silent` (reads, never answers), `freezer` (relay that stops mid-stream),
  `blackhole` (dials hang), `dial`, `newSigner`, `usable`, `eventually`.
- `rawClient` (in `leak_test.go`) hand-rolls curve25519 + aes128-gcm packet framing because the
  library's own client cannot misbehave; `str` / `frame` / `readPacket` are shared with
  `input_test.go`.
- For log assertions, build the server with `slog.New(slog.NewTextHandler(&lockedBuffer{}, nil))`;
  otherwise pass `slog.New(slog.DiscardHandler)`. `refuse_test.go` uses a deliberately slow handler to
  widen a race window.
- Realistic policy tests construct a `*config.Config` and `users.Store` directly (`auth_test.go`,
  `revoke_test.go`) rather than mocking `Policy`.
- Config tests write YAML into `t.TempDir()` and call `Load`; `hostkey` tests assert file mode and
  that a corrupt existing key is kept, not regenerated.

## Configuration

YAML loaded with `yaml.Strict()`: unknown keys and duplicate keys are errors, not warnings.
Destinations are `host:port` with a numeric port (a named port can never match a client request),
and users reference destination lists by name. See `docs/configuration.md` for the shape and
`TestLoadRejects` for the full list of rejections.

Lines annotated `#nosec G304` mark file paths that come from the operator's command line or config;
keep the annotations when moving that code.

## Before upgrading x/crypto or Go

1. `go test -race ./...` and `govulncheck ./...`.
2. Walk the table under "Library behavior jumpd depends on" in `docs/design.md`. It names the test
   for each behavior jumpd relies on, and says where there is none. A silent security regression is possible without a
   compile error.
3. Confirm the library's reader queue is still 16 packets and that version-line parsing is unchanged.

## Keeping the docs true

`docs/operations.md` repeats the limits and log messages, `docs/configuration.md` the config rules,
and `docs/design.md` the behavior of each stage. Change them with the code.

## Commits

Small, focused commits, each with its tests. The subject is `area: what it does`, naming several
areas where needed (`jump, cmd: ...`), and the body is unwrapped prose saying why.

## Status worth knowing

The deployment topology under "The network path" in `docs/design.md` (router dst-NAT into a DMZ container, router DNS for
resolving forwards, router zone rules bounding reachable networks) has never been deployed or tested
in that form. The "Known weaknesses" list there is current, including that a holder
of a listed key can still trigger the library leak after login, and that a fast enough flood can
lock out new addresses.
