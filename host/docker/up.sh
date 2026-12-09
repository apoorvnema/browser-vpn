#!/bin/sh
# OpenVPN runs this once the tunnel is up. If the server pushes DNS servers,
# use them; otherwise keep 1.1.1.1. Either way, lookups go through the tunnel.
dns=""
i=1
while :; do
  eval "opt=\${foreign_option_$i:-}"
  [ -z "$opt" ] && break
  case "$opt" in
    "dhcp-option DNS "*)  dns="$dns ${opt#dhcp-option DNS }" ;;
    "dhcp-option DNS6 "*) dns="$dns ${opt#dhcp-option DNS6 }" ;;
  esac
  i=$((i + 1))
done

if [ -n "$dns" ]; then
  { for s in $dns; do echo "nameserver $s"; done; } > /etc/resolv.conf
  echo "browser-vpn: using the VPN's DNS servers:$dns"
else
  echo "browser-vpn: the server pushed no DNS servers, using 1.1.1.1 through the tunnel"
fi
exit 0
