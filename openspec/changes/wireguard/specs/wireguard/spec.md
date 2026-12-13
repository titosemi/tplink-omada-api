# WireGuard CLI management

Goal: manage Omada WireGuard interfaces/servers and remote peers from the existing CLI and Python client, without requiring the controller UI.

- Support list/show/create/update/enable/disable/delete for interfaces and peers where the installed API supports each operation.
- Support client configuration export, using client key material explicitly provided or generated for that client; never assume an existing client's private key can be recovered.
- Inspect real controller UI/API contracts before choosing endpoints or payloads. Distinguish the installed legacy interface/peer model from newer VPN-server/client models.
- Keep WireGuard's routing/allowed-address configuration distinct from gateway ACL enforcement. Reuse ACL/IP-group commands for VLAN/IP/port restrictions.
- Preserve existing CLI VPN commands. Validate keys, addresses and resource identity; redact secrets from normal output. Mutation previews precede explicit --apply. Verify writes by reading back; never retry uncertain writes automatically.
- Read-only discovery against the configured controller is authorized. Live network mutations require a concrete, approved test scope; offline tests must cover write behavior first.
- Develop from upstream/master in feature/wireguard; integrate tested changes into integration. Preserve other worktrees and local work. Do not push without a request.
