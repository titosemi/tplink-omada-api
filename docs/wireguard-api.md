# WireGuard controller contract

Inspected read-only on configured controller 5.15.8.12, 2026-11-13. UI source: `/modules/js/index-4jX1uLM9.js`; endpoint map `/modules/js/virtual_svg-icons-split-Cusi8r3-.js`.

Paths relative to `/{controller}/api/v2/sites/{site}/`:

| Resource | List / create | Update / delete |
|---|---|---|
| Interface | `setting/wireguard` (GET / POST) | `setting/wireguard/{id}` (PUT / DELETE) |
| Peer | `setting/wireguard/peer` (GET / POST) | `setting/wireguard/peer/{id}` (PUT / DELETE) |
| Status | `insight/wireguard` (GET) | — |

Lists use `currentPage`, `currentPageSize`; responses contain `data`, `currentPage`, `currentSize`, `totalRows`. Peer inventory also advertises `supportDomain`. All four read endpoints were confirmed live; the configured site returned empty collections. Mutations are established from UI source and tested offline, not applied to the live gateway.

Interface editor body: `name`, `mtu` (576–1440, default 1420), `listenPort` (1–65535, default 51820), `privateKey`, `localIp` (IPv4 address), `status`. Public key is derived, not submitted by the editor.

Peer editor body: `name`, `interfaceId`, `publicKey`, `endPoint`, `endPointPort`, `allowAddress` (CIDR strings), `presharedKey`, `keepAlive` (0–65535, default 25), `comment` (up to 128 characters), `status`. Name length is 1–64 characters. Endpoint/port must be supplied together; DNS endpoints require `supportDomain`. Empty optional strings are removed by the editor. Deletes have no request body. Status toggles use PUT, not the generic VPN policy PATCH endpoint.

This installed model uses interfaces/peers for both remote access and site-to-site. Newer Omada server/client policy models need separate contract discovery; do not assume the same DTO. Client export is generated locally from a peer plus an explicitly supplied matching client private key, public server key, endpoint and requested client routes. Export never treats peer `allowAddress` as client-side destination routes or as ACL authorization.

## Controller/gateway inventory mismatch

Read-only investigation on the same controller found `setting/wireguard` and `setting/wireguard/peer` empty in both the actual UI and API, while `GET insight/routing/gateway` reported a live `wg1998973948` interface with routes to `192.169.90.2` and `192.169.90.10`. The user confirmed access to the controller LAN address via iOS WireGuard over 5G. This proves that empty controller inventory cannot be treated as absence of gateway configuration; the underlying reason is not established.

`insight/routing/gateway` uses the same legacy pagination envelope. WireGuard interfaces are observed as `wg` followed by digits; destinations are in `destinationIp`. The CLI exposes these independent observations via `wireguard diagnose`, and mutation preflight refuses an empty controller inventory accompanied by live WireGuard routes. Routes do not recover private/public keys, peer names, disabled peers, or handshake status. No restore, provisioning or network policy changes were performed during investigation.
