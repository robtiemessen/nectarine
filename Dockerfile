# syntax=docker/dockerfile:1
#
# One file, three images:
#   docker build --target scratch -t nectarine:scratch .   # just the binary
#   docker build --target busybox -t nectarine:busybox .   # adds a small shell
#   docker build --target alpine  -t nectarine:alpine  .   # adds shell and apk
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
# Built for size: no HTTP/2 (nothing here needs it), no function inlining and no
# debug symbols.
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -tags nethttpomithttp2 -gcflags=all=-l \
    -ldflags='-s -w -buildid=' -o /out/usr/bin/nectarine .
COPY LICENSE THIRD_PARTY_LICENSES /out/usr/share/licenses/nectarine/
# Let's Encrypt and syslog over TLS need CA certificates. /data and /logs must
# belong to the runtime user so that new named volumes inherit that ownership.
RUN mkdir -p /out/etc/ssl/certs /data /logs \
 && cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/

FROM alpine:3.25 AS alpine
COPY --from=build /out/ /
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build --chown=65532:65532 /logs /logs
USER 65532:65532
VOLUME ["/data", "/logs"]
ENTRYPOINT ["/usr/bin/nectarine"]

FROM busybox:1.38-musl AS busybox
COPY --from=build /out/ /
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build --chown=65532:65532 /logs /logs
USER 65532:65532
VOLUME ["/data", "/logs"]
ENTRYPOINT ["/usr/bin/nectarine"]

# Last, so it is also the default target.
FROM scratch AS scratch
COPY --from=build /out/ /
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build --chown=65532:65532 /logs /logs
USER 65532:65532
VOLUME ["/data", "/logs"]
ENTRYPOINT ["/usr/bin/nectarine"]
