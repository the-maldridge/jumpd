FROM docker.io/library/golang:1.27.1-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/bin/jumpd ./cmd/jumpd && \
    mkdir -p /out/var/lib/jumpd

FROM scratch
COPY --from=build /out/ /
EXPOSE 22
ENTRYPOINT ["/bin/jumpd"]
CMD ["-config", "/etc/jumpd/jumpd.yml"]
