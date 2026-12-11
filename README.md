# Highlight VPN Routing

Client routing profiles for Happ, INCY and Mihomo.

## Rules

Routing rules are stored in the rules directory.

- direct-domains.txt
- direct-ips.txt
- proxy-domains.txt
- proxy-ips.txt
- block-domains.txt
- block-ips.txt

## GEO databases

Source: local RosPanel installation.

    /var/lib/rospanel/geo/

## Update

    ./update.sh

Generated profiles are stored in release/.

## Routing priority

BLOCK > PROXY > DIRECT

Default: PROXY
