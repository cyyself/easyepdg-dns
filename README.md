# Easy ePDG DNS

Easy ePDG DNS (`easyepdg-dns`) is a lightweight DNS server for testing VoWiFi (Wi-Fi Calling) networks.

When a phone connects to VoWiFi, it looks up `epdg.epc.mnc<XX>.mcc<YYY>.pub.3gppnetwork.org` to find the carrier's ePDG gateway. With any configurable routed `/64` IPv6 prefix (using `2406:840:f990:e9d6::/64` in the examples below), `easyepdg-dns` lets you encode your SIM's MCC, MNC, and target ePDG IPv4 directly into the DNS server's IPv6 address — so anyone can point their phone or Wi-Fi router at a custom IPv6 DNS address and immediately resolve their lab ePDG, while normal internet domains still work as usual.

## How the IPv6 DNS Address Works

Given your configured `/64` prefix (`routed_prefix` in `config.toml`), the second half of the IPv6 address encodes the mode, MCC, MNC, and IPv4 address:

```text
<your /64 prefix> : <mode><mcc> : <mnc> : <ipv4>
```

- **`<mcc>` and `<mnc>`**: written directly as decimal digits in hex (for example, MCC `001` -> `001`, MCC `460` -> `460`, MNC `01` -> `01`).
- **`<ipv4>`**: your ePDG's IPv4 address written directly at the end (`:192.168.1.1`). For modes `6` and `a` it must be the public IPv4 address you register the `AAAA` record from (see [HTTP API](#http-api-httpseasyepdg-dnscyyselfname)).
- **`<mode>`** (the first hex digit after the `/64` prefix):
  - **`0`** — **IPv4 only**: returns the `A` record (`192.168.1.1`) and no `AAAA` record.
  - **`6`** — **IPv6 only**: returns your registered `AAAA` record (from the HTTP API) and no `A` record.
  - **`a`** — **Dual-stack (mixed)**: returns both the `A` record and your registered `AAAA` record.

### Examples (Prefix `2406:840:f990:e9d6::/64`, MCC `001`, MNC `01`, IPv4 `192.168.1.1`)

| Mode | DNS Server IPv6 to Put on Your Phone / Router | `epdg.epc.mnc01.mcc001...` Result |
|---|---|---|
| IPv4 only (`0`) | `2406:840:f990:e9d6:0001:01:192.168.1.1` (`2406:840:f990:e9d6:1:1:192.168.1.1`) | `A` -> `192.168.1.1` |
| IPv6 only (`6`) | `2406:840:f990:e9d6:6001:01:192.168.1.1` | `AAAA` -> your registered IPv6 |
| Mixed (`a`) | `2406:840:f990:e9d6:a001:01:192.168.1.1` | `A` -> `192.168.1.1` + `AAAA` -> your registered IPv6 |

*(Both 2-digit `mnc01` and 3GPP 3-digit `mnc001` queries are matched automatically. On the public service the `6` and `a` rows only work if `192.168.1.1` is replaced by your own public IPv4, because that is the only address you can register an `AAAA` record for.)*

All other websites (captive portal checks, normal browsing, CDNs) are forwarded to the upstream DNS servers configured in `config.toml`, with EDNS Client Subnet (ECS) enabled so users still get their nearest CDN node.

MariaDB stores only the registered `AAAA` records. DNS query rate limits are set in `config.toml` or with command-line flags (see [DNS Query Rate Limiting](#dns-query-rate-limiting)).

## Quick Start

### 1. Configure Your `/64` Prefix and Database
1. Create a MariaDB database for the registered `AAAA` records (the table is created automatically on startup when `auto_migrate = true`).
2. Copy `config.example.toml` to `config.toml` and set your `routed_prefix` (for example `"2406:840:f990:e9d6::/64"`) and `database.url`.
   *(You can also override `routed_prefix` at runtime with `--routed-prefix <CIDR>` or `EASYEPDG_ROUTED_PREFIX=<CIDR>`, and set `enable_epdg_aaaa = false` under `[dns]` if you want to disable `AAAA` responses completely.)*

### 2. Route the `/64` Locally and Run
```bash
./scripts/setup-anyip.sh --from-config config.toml
cargo run --release -- --config config.toml
```

### 3. Run as a `systemd` Service

The systemd unit reads `routed_prefix` automatically from `/etc/easyepdg-dns/config.toml` (and optional `/etc/default/easyepdg-dns`), so you only configure your `/64` prefix in one place:

```bash
# 1. Build and install binaries
cargo build --release
sudo install -m 0755 target/release/easyepdg-dns /usr/local/bin/easyepdg-dns
sudo install -m 0755 scripts/setup-anyip.sh /usr/local/bin/easyepdg-setup-anyip

# 2. Install configuration (0600 root-only; systemd passes it via LoadCredential)
sudo mkdir -p /etc/easyepdg-dns
sudo cp config.example.toml /etc/easyepdg-dns/config.toml
sudo chmod 0600 /etc/easyepdg-dns/config.toml
sudo nano /etc/easyepdg-dns/config.toml   # set routed_prefix, database.url, [ratelimit]

# 3. Install and enable the systemd unit
sudo cp deploy/easyepdg-dns.service /etc/systemd/system/easyepdg-dns.service
sudo systemctl daemon-reload
sudo systemctl enable --now easyepdg-dns

# 4. Check status and logs
sudo systemctl status easyepdg-dns
sudo journalctl -u easyepdg-dns -f
```

Extra command-line flags (for example DNS query limits) can go in `/etc/default/easyepdg-dns`:

```bash
EASYEPDG_ARGS="--global-qps 8000 --limit 2001:db8::/32=50,100"
# Optional prefix override (or --routed-prefix in EASYEPDG_ARGS). Before start, the unit asks
# `easyepdg-dns --print-routed-prefix` which prefix will be served, so the AnyIP route always matches.
EASYEPDG_ROUTED_PREFIX="2406:840:f990:e9d6::/64"
```

### Sharing Port 53 With Another DNS Server

If another DNS server (such as BIND) already listens on port 53, let easyepdg-dns listen on a spare port and redirect only port-53 traffic for your `/64` to it. Everything else on port 53 still reaches the other server:

```toml
[dns]
listen_ipv6 = "[::]:10053"
enable_ipv4 = false
```

```bash
# /etc/default/easyepdg-dns
EASYEPDG_DNAT_PORT=10053
```

On start, the unit installs an nftables table `ip6 easyepdg_dns` that rewrites only the port (`:53` -> `:10053`) for UDP and TCP to the `/64`. The destination address is kept, so easyepdg-dns still sees which address was queried, and replies go out from port 53 again. Direct traffic to the spare port is dropped.

## DNS Query Rate Limiting

Every DNS query uses one token from a token bucket. UDP and TCP use the same limits but **separate buckets**: UDP source addresses can be forged, so spoofed UDP floods sent in a victim's name can't use up the victim's TCP budget. Limits are set **only** in `config.toml` or with local command-line flags. They are not stored in MariaDB, and the HTTP API cannot read or change them. Restart the service to apply changes.

A client is checked against:

1. **The global limit**: `global_qps` / `global_burst`, shared by every client (`0` = unlimited).
2. **A per-prefix limit**: the longest matching `[[ratelimit.rules]]` entry. If no rule matches, the fallback limit applies: one bucket per client `/48` (IPv6) or `/24` (IPv4).

```toml
[ratelimit]
global_qps = 5000.0
global_burst = 10000.0
fallback_ipv6_prefix_len = 48
fallback_ipv6_qps = 100.0
fallback_ipv6_burst = 200.0
udp_exceed_action = "drop"     # or "truncate" / "refused" (these reply to spoofed floods)
udp_amplification_bytes_per_sec = 8192          # see "Not a Traffic Flood Source"
udp_global_amplification_bytes_per_sec = 1048576

# One bucket shared by the whole /48
[[ratelimit.rules]]
cidr = "2406:840:f990::/48"
qps = 50.0
burst = 100.0

# One bucket per /56 inside the /32
[[ratelimit.rules]]
cidr = "2001:db8::/32"
qps = 20.0
grouping_prefix_len = 56

# Block a prefix completely
[[ratelimit.rules]]
cidr = "203.0.113.0/24"
qps = 0.0
```

The same settings as command-line flags. A `--limit` replaces any config rule with the same CIDR:

```bash
easyepdg-dns --config config.toml \
  --global-qps 8000 --global-burst 16000 \
  --limit 2406:840:f990::/48=50,100 \
  --limit 2001:db8::/32=20,40,56 \
  --limit 203.0.113.0/24=0
```

`--limit` syntax is `CIDR=QPS[,BURST[,GROUPING_PREFIX_LEN]]`. `BURST` defaults to `2 x QPS`. To check the config and print the effective limits without starting the server, run:

```bash
easyepdg-dns --config config.toml --check
```

## Large Queries Use TCP

To keep UDP replies small (and limit amplification), large DNS messages go over TCP:

- **Large UDP queries**: a UDP query larger than `dns.max_udp_query_bytes` (default `512`) only gets a small `TC=1` reply, so the client sends it again over TCP.
- **Large UDP answers**: an answer larger than `dns.max_udp_response_bytes` (default `1232`) gets `TC=1` instead, and the client fetches it over TCP. The limit is lowered to the client's EDNS buffer size, or to `512` bytes for clients without EDNS.
- **Upstream**: a forwarded query larger than `upstream.tcp_query_threshold_bytes` (default `512`) is sent to the upstream resolver over TCP. Queries that arrive over TCP are always forwarded over TCP.
- **TCP connections**: at most `dns.tcp_max_connections` (default `4096`) in total and `dns.tcp_max_connections_per_subnet` (default `16`) per client `/48` or `/24`. A connection that waits longer than `dns.tcp_idle_timeout_ms` (default `3000`) for its next query is closed, so slots are expensive to hoard.

## Not a Traffic Flood Source

This is a public, best-effort service: it may be flooded, but it must not become a tool for flooding others. UDP source addresses can be forged, so with the default settings the bytes a forged query can make this server send are capped:

| Reply | Limit (defaults) |
|---|---|
| UDP query over its rate limit | Dropped; nothing is sent. |
| UDP reply larger than its query | The extra bytes come out of a budget of **8 KiB/s per client `/48` or `/24`** (32 KiB burst) and **1 MiB/s in total** (4 MiB burst). Once a budget is used up, the reply becomes a `TC=1` no larger than the query, and the client must retry over TCP. |
| Any other UDP reply | No larger than the query, and limited by the query rate limits. |
| `ANY`, `AXFR`/`IXFR`, oversized UDP queries | `ANY` is never forwarded, zone transfers are refused, and oversized queries only get a small `TC=1`. |

So a spoofed flood aimed at one victim network gets at most about 8 KiB/s of amplified traffic from this server, and about 1 MiB/s across all victims. TCP (and the HTTP API) can't be used for reflection, because the handshake verifies the source address.

One reflection path sits in the kernel: Linux re-sends a `SYN-ACK` for a forged `SYN` up to 5 times. To keep that close to 1:1 on the server, run:

```bash
sudo sysctl -w net.ipv4.tcp_synack_retries=2   # also applies to TCP over IPv6
```

## HTTP API (`https://easyepdg-dns.cyyself.name`)

### Generate Your DNS Server IPv6 Addresses
```bash
curl "https://easyepdg-dns.cyyself.name/api/v1/encode?mcc=001&mnc=01&ipv4=192.168.1.1"
# Leave out ipv4 to use the public IPv4 address you connect from:
curl -4 "https://easyepdg-dns.cyyself.name/api/v1/encode?mcc=001&mnc=01"
```

### Register or Update an `AAAA` Record (`:6...` and `:a...` modes)
A record belongs to the **public IPv4 address you connect from**: the API takes no `ipv4`, so nobody can register records for an address they don't hold. Always use `curl -4` (requests over IPv6 are refused), and run it on the host whose public IPv4 the DNS address should contain, normally your ePDG (in `a` mode that IPv4 is also the `A` answer).

Records can be valid for up to **7 days** (`604800` seconds) with a custom DNS `ttl`:

```bash
curl -4 -X POST "https://easyepdg-dns.cyyself.name/api/v1/records" \
  -H "Content-Type: application/json" \
  -d '{
    "mcc": "001",
    "mnc": "01",
    "epdg_ipv6": "2001:db8:1234::1",
    "valid_duration_secs": 86400,
    "ttl": 60
  }'
```

If your public IPv4 address is `203.0.113.7`, the response is (formatted here):

```json
{
  "listeners": {
    "ipv4_only": "2406:840:f990:e9d6:1:1:203.0.113.7",
    "ipv6_only": "2406:840:f990:e9d6:6001:1:203.0.113.7",
    "dual_stack": "2406:840:f990:e9d6:a001:1:203.0.113.7"
  },
  "epdg_ipv6": "2001:db8:1234::1",
  "mcc": "001",
  "mnc_3digit": "001",
  "mnc_2digit": "01",
  "ipv4": "203.0.113.7",
  "epdg_aaaa_enabled": true,
  "ttl": 60,
  "valid_duration_secs": 86400,
  "remaining_secs": 86400,
  "token_protected": false,
  "expires_at": "2026-12-04T08:00:00.123Z",
  "created_at": "2026-12-03T08:00:00.123Z",
  "updated_at": "2026-12-03T08:00:00.123Z"
}
```

- `listeners`: the DNS server addresses to put on your phone or router. `ipv6_only` (mode `6`) and `dual_stack` (mode `a`) answer with this `AAAA` record; `ipv4_only` (mode `0`) never does.
- `ipv4`: the public IPv4 address the record belongs to (the one you connected from).
- `remaining_secs` / `expires_at`: when the record expires. `token_protected`: whether changes need a token.
- `epdg_aaaa_enabled`: `false` if the server has `AAAA` answers turned off (`dns.enable_epdg_aaaa`).

`PUT` and `GET` return the same object. Run the same command again to update the record, or update it by listener address (which must contain your IPv4):

```bash
curl -4 -X PUT "https://easyepdg-dns.cyyself.name/api/v1/records/2406:840:f990:e9d6:6001:1:203.0.113.7" \
  -H "Content-Type: application/json" \
  -d '{"epdg_ipv6": "2001:db8:1234::1", "valid_duration_secs": 604800, "ttl": 120}'
```

Only requests from the record's IPv4 address can update or delete it. If you share that address with others (for example behind carrier-grade NAT), add `"token": "your-secret"` when you create the record; after that, changes also need the token (in the JSON body or as `Authorization: Bearer <token>`).

Each client `/24` can have at most `aaaa.max_active_records_per_subnet` (default `32`) active records; creating more returns HTTP `429` until some are deleted or expire.

### Query & Delete a Record
```bash
# Anyone can look up a record by listener address
curl "https://easyepdg-dns.cyyself.name/api/v1/records/2406:840:f990:e9d6:6001:1:203.0.113.7"
# Your own record, and deleting it
curl -4 "https://easyepdg-dns.cyyself.name/api/v1/records?mcc=001&mnc=01"
curl -4 -X DELETE "https://easyepdg-dns.cyyself.name/api/v1/records?mcc=001&mnc=01"
```

`DELETE` returns:

```json
{"deleted": true}
```

Errors return an HTTP error status with a message, for example `400` for a request over IPv6:

```json
{"error": "this request came over IPv6 (2001:db8::1), but records belong to the public IPv4 address you connect from; retry over IPv4 (for example `curl -4`)"}
```

| Status | When |
|---|---|
| `400` | Invalid input, `ipv4` sent to a write request, or a request over IPv6 |
| `403` | Wrong or missing token, a token added to a record created without one, a listener that belongs to another IPv4, or a non-public client address |
| `404` | No active record for this listener |
| `429` | Too many writes, or your `/24` already has the maximum number of records |
| `503` | The server is overloaded; retry later |
| `507` | The server's total record quota is full |

### Running Your Own Instance
Because records belong to the client's IPv4 address, the HTTP API needs an IPv4 address (an `A` record for its hostname) and must see real client addresses. Put it behind a reverse proxy on the same host that sets `X-Real-IP` (for example nginx `proxy_set_header X-Real-IP $remote_addr;`); only proxies connecting over loopback are trusted. Requests from private, shared (`100.64.0.0/10`), or loopback addresses are refused, which also catches a proxy that hides client addresses (such as one on a Docker bridge). For a LAN or lab deployment, set `aaaa.allow_private_client_ipv4 = true`.

## License

MIT. See [LICENSE](LICENSE).
