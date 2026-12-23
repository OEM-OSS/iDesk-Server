# Runtime image. The binaries are built ahead of this, per architecture, and
# dropped in `bin/<target arch>/` — cross-compiling on the host is minutes,
# building under emulation is the better part of an hour.
#
# The release workflow packages the same three iDesk binaries for both targets.
FROM alpine:3.20

# The console link uses native roots. Alpine normally ships the CA bundle.
RUN test -s /etc/ssl/certs/ca-certificates.crt || apk add --no-cache ca-certificates

ARG TARGETARCH

COPY bin/${TARGETARCH}/idesk-hbbs bin/${TARGETARCH}/idesk-hbbr bin/${TARGETARCH}/idesk-utils /usr/bin/
# Old all-in-one images COPY only these three paths. Hard links remain
# standalone executables even when the new paths are absent downstream.
RUN cd /usr/bin && chmod +x idesk-hbbs idesk-hbbr idesk-utils \
    && ln idesk-hbbs hbbs && ln idesk-hbbr hbbr && ln idesk-utils cortendesk-utils \
    && idesk-hbbs --version && idesk-hbbr --version

# hbbs keeps its key pair and peer database in the working directory. Upstream
# used /root and every published compose file mounts a volume there, so moving
# it would silently orphan people's keys on upgrade.
WORKDIR /root
VOLUME /root

# hbbs: 21115 NAT test, 21116 tcp+udp signalling, 21118 websocket.
# hbbr: 21117 relay, 21119 websocket.
EXPOSE 21115 21116 21116/udp 21117 21118 21119

CMD ["idesk-hbbs"]
