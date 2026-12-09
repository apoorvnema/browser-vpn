#!/bin/sh
# Runs inside the container. Every network change here (the tun adapter,
# routes, firewall rules) exists only in this container, not on the PC.
set -eu

# Kill switch: the proxy user may only answer the browser (traffic from
# port 1080) and reach the internet through the VPN (tun+). When the tunnel
# is down, its connections are refused instead of going out unprotected.
for ipt in iptables ip6tables; do
  if ! {
    $ipt -A OUTPUT -m owner --uid-owner socks -o lo -j ACCEPT &&
    $ipt -A OUTPUT -m owner --uid-owner socks -o tun+ -j ACCEPT &&
    $ipt -A OUTPUT -m owner --uid-owner socks -p tcp --sport 1080 -j ACCEPT &&
    $ipt -A OUTPUT -m owner --uid-owner socks -j REJECT
  }; then
    if [ "$ipt" = iptables ]; then
      echo "browser-vpn: could not set up the kill switch, refusing to start" >&2
      exit 1
    fi
  fi
done

su-exec socks /opt/bvpn/socksd -listen 0.0.0.0:1080 &

set -- --config /vpn/client.ovpn \
  --script-security 2 --up /opt/bvpn/up.sh \
  --redirect-gateway def1 \
  --pull-filter ignore block-outside-dns \
  --allow-compression asym \
  --auth-nocache \
  --verb 3
if [ -f /vpn/auth.txt ]; then
  set -- "$@" --auth-user-pass /vpn/auth.txt
fi
exec openvpn "$@"
