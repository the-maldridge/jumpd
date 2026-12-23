# The build runs on the builder's own architecture and cross-compiles,
# which without cgo needs no emulation.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/bin/jumpd ./cmd/jumpd && \
    mkdir -p /out/var/lib/jumpd

# bin exports only the binary: docker build --target bin --output out .
FROM scratch AS bin
COPY --from=build /out/bin/jumpd /jumpd

FROM scratch
COPY --from=build /out/ /
EXPOSE 22
ENTRYPOINT ["/bin/jumpd"]
CMD ["-config", "/etc/jumpd/jumpd.yml"]
