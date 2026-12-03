#!/usr/bin/env bash
set -euo pipefail

CONFIG_FILE=""
PREFIX="${EASYEPDG_ROUTED_PREFIX:-}"
DNAT_PORT="${EASYEPDG_DNAT_PORT:-}"

if [[ "${1:-}" == "--from-config" ]]; then
    CONFIG_FILE="${2:?missing path after --from-config}"
    shift 2
fi

# The route must match the prefix the daemon serves, so with --from-config the daemon itself
# resolves it: same TOML parser and same precedence (--routed-prefix in EASYEPDG_ARGS >
# EASYEPDG_ROUTED_PREFIX > config file). An explicit PREFIX argument overrides everything.
# Fail closed instead of guessing.
EASYEPDG_BIN="${EASYEPDG_BIN:-$(command -v easyepdg-dns || true)}"

if [[ -n "${1:-}" ]]; then
    PREFIX="$1"
elif [[ -n "${CONFIG_FILE}" ]]; then
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        echo "error: config file ${CONFIG_FILE} not found" >&2
        exit 1
    fi
    if [[ -n "${EASYEPDG_BIN}" && -x "${EASYEPDG_BIN}" ]]; then
        # EASYEPDG_ARGS is word-split on purpose, exactly like systemd's $EASYEPDG_ARGS in ExecStart.
        # shellcheck disable=SC2086
        if ! PREFIX="$("${EASYEPDG_BIN}" --config "${CONFIG_FILE}" ${EASYEPDG_ARGS:-} --print-routed-prefix)"; then
            echo "error: ${EASYEPDG_BIN} rejected ${CONFIG_FILE}; not touching routes" >&2
            exit 1
        fi
    elif [[ -z "${PREFIX}" ]]; then
        echo "warning: easyepdg-dns not found (set EASYEPDG_BIN); reading routed_prefix with a simple pattern" >&2
        PREFIX="$(sed -nE "s/^[[:space:]]*routed_prefix[[:space:]]*=[[:space:]]*[\"']([^\"']+)[\"'].*/\\1/p" "${CONFIG_FILE}" | head -n 1)"
        if [[ -z "${PREFIX}" ]]; then
            echo "error: could not read dns.routed_prefix from ${CONFIG_FILE}; set EASYEPDG_ROUTED_PREFIX" >&2
            exit 1
        fi
    fi
fi

if [[ -z "${PREFIX}" ]]; then
    echo "usage: $0 [--from-config FILE] [PREFIX/64] [DNAT_PORT]   (or set EASYEPDG_ROUTED_PREFIX)" >&2
    exit 1
fi
if [[ "${PREFIX}" != */64 ]]; then
    echo "error: routed prefix '${PREFIX}' must be a /64" >&2
    exit 1
fi
DNAT_PORT="${2:-${DNAT_PORT:-}}"

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    SUDO=""
else
    SUDO="sudo"
fi

echo "Configuring Linux AnyIP local route for ${PREFIX} on lo..."
${SUDO} ip -6 route replace local "${PREFIX}" dev lo
ip -6 route show table local | grep -F "${PREFIX}" || true

if [[ -n "${DNAT_PORT}" ]]; then
    if ! [[ "${DNAT_PORT}" =~ ^[0-9]+$ ]] || (( DNAT_PORT < 1 || DNAT_PORT > 65535 )); then
        echo "error: DNAT port '${DNAT_PORT}' is not a port number" >&2
        exit 1
    fi
    echo "Installing nftables port-only DNAT (:53 -> :${DNAT_PORT}) for ${PREFIX}..."
    ${SUDO} nft -f - <<EOF
table ip6 easyepdg_dns
delete table ip6 easyepdg_dns

table ip6 easyepdg_dns {
    chain prerouting {
        type nat hook prerouting priority dstnat - 5; policy accept;
        ip6 daddr ${PREFIX} udp dport 53 counter dnat to :${DNAT_PORT}
        ip6 daddr ${PREFIX} tcp dport 53 counter dnat to :${DNAT_PORT}
    }

    chain output {
        type nat hook output priority dstnat - 5; policy accept;
        ip6 daddr ${PREFIX} udp dport 53 counter dnat to :${DNAT_PORT}
        ip6 daddr ${PREFIX} tcp dport 53 counter dnat to :${DNAT_PORT}
    }

    # Only redirected port-53 traffic may reach the alternate port; direct traffic to it is dropped.
    chain input {
        type filter hook input priority filter - 5; policy accept;
        meta l4proto { tcp, udp } th dport ${DNAT_PORT} ct status dnat accept
        meta l4proto { tcp, udp } th dport ${DNAT_PORT} counter drop
    }
}
EOF
fi

echo "Done. easyepdg-dns can now answer UDP/TCP DNS traffic for all addresses in ${PREFIX}."
