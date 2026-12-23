# jumpd

An SSH jump host that does nothing else. Users log in with a public key, and
the login grants TCP forwarding to the destinations listed for them, which is
what `ssh -J` and `ssh -W` use. There is no shell, exec, sftp, agent
forwarding or remote forwarding.

> [!IMPORTANT]
> ## AI-generated code
>
> This was developed with extensive use of LLM tooling, and has not
> had an independent human-driven security audit. It is meant to face
> the internet, so read it, and the [known
> weaknesses](docs/design.md#known-weaknesses), before you rely on it.
>
> I've read the code, I understand what it does, but this is part of
> the moat in a castle-and-moat security architecture and I do not
> consider myself to be qualified to do that level of review on my
> own.  If you find this tooling useful, your review is greatly
> appreciated.

## Quick start

Write a configuration:

```yaml
destinations:
  lab:
    - lab1.example.net:22
users:
  alice:
    keys:
      - ssh-ed25519 AAAA... alice@laptop
    destinations: [lab]
```

Run it, with that file at `./etc/jumpd.yml`:

```sh
docker run -d --name jumpd -p 22:22 \
  -v "$PWD/etc:/etc/jumpd:ro" \
  -v jumpd-data:/var/lib/jumpd \
  ghcr.io/the-maldridge/jumpd:latest
```

Then jump through it from a client:

```sh
ssh -J alice@jump.example.net alice@lab1.example.net
```

Published ports like these can hide client addresses from jumpd, which weakens
its login limits. See [running jumpd](docs/operations.md#networking).

## Installing

Tagged releases publish:

* a multi-architecture image, `ghcr.io/the-maldridge/jumpd`, for amd64 and arm64;
* static Linux binaries, `jumpd-linux-amd64` and `jumpd-linux-arm64`, with
  `SHA256SUMS`, on the releases page.

A prerelease such as `v1.2.3-rc1` is published only under its own version and
never becomes `latest`.

To build from source:

```sh
go build ./cmd/jumpd
./jumpd -config jumpd.yml
```

## Documentation

* [Configuration](docs/configuration.md): the file, and client setup.
* [Running jumpd](docs/operations.md): deployment, reloading, logs, limits and
  troubleshooting.
* [Design](docs/design.md): how a connection is handled, and what relies on
  the SSH library rather than on jumpd.

## Development

```sh
go test -race ./...
go vet ./...
```

CI also runs `govulncheck`, `staticcheck` and `gosec`, and builds the image.
Pushing a tag like `v1.2.3` runs the same checks and then publishes a release.
