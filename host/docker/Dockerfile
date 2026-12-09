FROM alpine:3.21
RUN apk add --no-cache openvpn iptables ip6tables su-exec \
 && adduser -D -H -s /sbin/nologin socks \
 && mkdir -p /vpn /opt/bvpn
ARG TARGETARCH
COPY socksd-${TARGETARCH} /opt/bvpn/socksd
COPY entrypoint.sh up.sh /opt/bvpn/
ENTRYPOINT ["/opt/bvpn/entrypoint.sh"]
