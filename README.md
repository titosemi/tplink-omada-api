# What's this?

A basic Python client for calling the TP-Link Omada controller API.

## Installation

```console
pip install tplink-omada-client
```

Note: Version 1.4 requires Python 3.11.
Note: Version 1.5 and later requires Python 3.13.

## Supported features

Only a subset of the controller's features are supported:
* Automatic Login/Re-login
* Basic controller information
* List sites
* Within site:
    * List Devices (APs, Gateways and Switches)
    * Basic device information
    * Get firmware information and initiating automatic updates
    * Port status and configuraton for Switches
    * Lan port configuration for Access Points
    * Gateway port status and WAN port Connect/Disconnect control
    * IP, IP-port and MAC group inventory and guarded create/modify/delete (source-derived; offline-tested)

Tested with OC200 on Omada Controller Version 5.5.7 - 6.2.x. Other versions may not be fully compatible.
Version 5.0.x is definitely not compatible.

## Controller update checks

`await client.check_firmware_updates()` follows the controller's configured release
channel. Omada 6.3 or later uses `maintenance/software/channelUpdate` directly for
both software and hardware controllers; older versions use
`controller/notification/updateInfo`. On 6.3 or later, you can check a different channel without changing
the controller's configuration or installing an update:

```python
updates = await client.check_firmware_updates(channel=0)  # Release channel
if updates.upgrade:
    print(updates.current_version, updates.latest_version)
    print(updates.release_notes)
```

Software controllers return application versions in `updates.software`. Hardware
controllers such as the OC200 return firmware versions in `updates.hardware`;
their release notes may describe a different controller application version.
An explicitly requested channel that is absent from the response, or channel
selection on a controller older than 6.3, raises `ValueError`.

## CLI

This package provides a simple CLI for interacting with one or more Omada Controllers. To start using the
CLI, you must first target a Controller.

```sh
$ omada -t NAME target --url https://your.omada.controller.here --user admin --password password --site MySite --set-default
```

Where `NAME` is a name of your choosing to identify the targeted controller. `--site` defaults to the Omada
default site name, 'Default'.  If you do not provide a password as an argument, you will be prompted for a
password.

### Configuration files

New configurations are stored in `$XDG_CONFIG_HOME/omada/config.ini`, or
`~/.config/omada/config.ini` when `XDG_CONFIG_HOME` is unset, empty or not an
absolute path. An existing XDG file takes precedence. Otherwise, an existing
`~/.omada.cfg` continues to be read and updated in place. Files are not merged
or automatically migrated. An unreadable or malformed selected file produces
an error rather than falling back to another file.

New application directories are private (`0700`); saved configuration files
use `0600`. Existing parent-directory permissions are left unchanged. Saves
replace the selected file only after the complete new contents have been
written; a failed save keeps the previous file. User-managed file symlinks
remain intact.

Enter passwords literally at the prompt; percent signs need no special escaping.
The stored INI format retains doubled percent signs (`%%`) for compatibility
with existing files/readers. If editing the INI manually, write each password
percent as `%%`. Password placeholders such as `%(username)s` are not expanded
into other configuration values. Configuration files contain credentials in
plain text; keep them private and out of version control.

Once you have successfully targeted a controller you can test that things are working by running:

```sh
$ omada devices
```
This will list all the devices being managed by your controller.

### Groups

Inspect and manage IP, IP-port and MAC groups using the existing configured target:

```sh
$ omada -t home group list
$ omada -t home group list --type mac
$ omada -t home group show "Example hosts"
$ omada -t home group show --type ip --id <group-id> --dump
```

List includes group kind, ID, name and writability. `--dump` on list/show is a
diagnostic view, not a stable automation schema or an accepted write payload.
Unknown kinds remain visible in inventory but cannot be written.

Create/modify/delete **preview by default**. Add `--apply` to apply and verify.
There is no mandatory token or preceding command invocation:

```sh
$ omada -t home group create --type ip --name "Example hosts" --subnet 192.0.2.7/32
$ omada -t home group create --type ip --name "Example hosts" --subnet 192.0.2.7/32 --apply
$ omada -t home group create --type ip-port --name HTTPS --subnet 192.0.2.0/24 --port 443
$ omada -t home group create --type mac --name "Example devices" --mac "Phone=02:AA:BB:CC:DD:01"
$ omada -t home group modify "Example hosts" --name "Trusted hosts"
$ omada -t home group modify --type ip --id <group-id> --name "Trusted hosts" --apply
$ omada -t home group delete --type ip --id <group-id>
$ omada -t home group delete --type ip --id <group-id> --apply
```

Selection prefers an exact ID, then a unique exact name; ambiguity fails. An
explicit `--id` requires `--type` and never falls back to a name. Kind is immutable.
Default/protected, malformed and unsupported target configurations fail closed.

Repeated `--subnet`, `--port` and `--mac` options **replace the whole selected
collection**, not append to it. Omitted collections are preserved. To retain
several members, supply all of them. Ports accept single numbers or inclusive
ranges (`--port 80 --port 1000-1010`), within 0..65535. Group names are trimmed
and limited to 64 UTF-16 code units. Supported new/replacement IP collections are
1–16 members for IP groups and 0–8 for IP-port groups; MAC membership and IP-port
port membership cannot be empty. Larger untouched collections are not truncated.

IP-port creation without `--subnet`, or modification with `--clear-subnets`,
means **no IP restriction**. The preview warns that those ports apply to any IP.
`--clear-subnets` is incompatible with `--subnet` and invalid for other kinds.

MAC addresses accept colon/dash notation. `--mac ADDRESS` preserves the alias
of a retained address; `--mac NAME=ADDRESS` changes it, and `--mac =ADDRESS`
explicitly clears it. Names containing `=` split at the final `=`. Retained
addresses keep their actual controller rule IDs; new addresses never borrow
removed members' IDs. Unspecified supported settings and metadata are preserved.

Typed library callers use `GroupProfile` from `tplink_omada_client.networks` and
the immutable requests/identity/member types from `tplink_omada_client.group_models`:

```python
from tplink_omada_client.group_models import GroupIdentity, GroupType, IpGroupUpdate

# site_client is an existing OmadaSiteClient for the intended controller/site.
identity = GroupIdentity(GroupType.IP, "example-group-id")
change = IpGroupUpdate(name="Trusted hosts")
preview = await site_client.preview_group_update(identity, change)
updated = await site_client.update_group(identity, change, expected_data=preview.before)
```

`get_groups`, `preview_group_create/update/delete` and `create_group`,
`update_group`, `delete_group` share the same validated lifecycle as the CLI.
Library mutation methods are explicit writes; the CLI adds the preview/apply gate.
Previews include immutable, non-secret `GroupContext` (controller endpoint/ID and
site ID). `GroupProfile.mac_members` returns read-only `ObservedMacMember` values
with opaque rule IDs and alias/rule presence flags, not editable request members.

Apply re-reads current inventory, binds a stable kind/ID, checks conflicts and
the same-invocation preview preimage, skips no-ops and verifies writes by read-back.
An acknowledgement alone is not success. A preview from a separate invocation
is informational: later apply validates current state, not a saved plan. Preflight
and verification are not atomic; concurrent controller changes can still race.

Group changes can affect existing consumers. Reference discovery is incomplete;
`count` does not establish that a group is unused. Controller dependency errors
are preserved; this feature does not detach consumers, cascade, roll back or add
mutation retries. Shared authentication retains its existing re-login/re-dispatch
behaviour, so this is not an exactly-once guarantee.
The observed UI serializer uses `count || null`: zero/null/absent metadata becomes
null on the wire, positive values are preserved, and raw preimages retain zero.
This specific normalization says nothing about backend reference semantics.

Timeouts, lost acknowledgements, mismatching read-back or interruption after a
possible write require **inspection before retrying**. Failure is nonzero; no
unverified success is printed. `GroupWriteUncertain` preserves the original cause,
safe controller/site context, conservative handoff history, acknowledgement status
and `request` versus `read-back` phase. Handoffs are not proof of delivery.
Cancellation stays `CancelledError` with detached `group_context`, `group_attempts`,
`group_phase`, `group_operation`, `group_identity` and `group_acknowledged` attributes;
only unresolved/acknowledged histories receive an uncertainty note and
`group_recovery`. Definitively rejected-only histories do not. For an uncertain
create, inspect inventory rather than blindly creating again. Group CLI failures
retain existing exit conventions and codes but omit malformed or secret-bearing
response details; original exceptions remain available to library callers.

The group wire contract was researched from an installed 5.15.8.12 frontend and
tested with synthetic offline transports. A separately authorised live smoke test
on that controller also passed inventory/detail, previews, create/modify/delete
and no-op checks for IP, IP-port and MAC groups, including clearing IP-port IP
restrictions and retaining/adding named MAC members. Existing groups were unchanged
and all disposable groups were deleted. This is evidence for that installation,
not a runtime pin, cross-version certification, capacity test or live dependency
rejection test; shared compatibility handling is unchanged.

Read-back accepts integer subnet masks and recognised response-only metadata;
these fields are not forwarded as editable settings. The observed plain IP-port
mode (`portType=0`, empty `portMaskList`) is supported; other port modes/masks and
non-custom resource markers fail closed for writes. A controller-populated count
is accepted only when it matches requested member cardinality on creation, or
tracks a cardinality change from a matching preimage count. Other count drift still
fails verification, and count never proves a group is unused. Other network domains
remain separate capabilities.

### Firmware

Check controller and device firmware, optionally selecting the controller's release channel:

```sh
$ omada firmware
$ omada firmware --channel 0 --release-notes
```

`--channel 0` checks the release channel on Omada 6.3 or later without changing the
controller's configured channel. Omit it to follow the configured channel. This
option applies only to the controller update check; device checks are unchanged.

For a hardware controller such as the OC200, preview the available update:

```sh
$ omada -t OC200 controller-firmware-update --channel 0 --release-notes
```

Add `--apply` to submit the update and restart the controller:

```sh
$ omada -t OC200 controller-firmware-update --channel 0 --apply
```

Each invocation checks the channel again and selects its latest available firmware.
Omit `--channel` to use the configured channel. The command does not change the
configured channel or update managed devices. It rejects software controllers and
updates prohibited by the controller. A successful exit after `--apply` means the
request was accepted; check the controller's web interface for installation progress.

### DHCP

List, create, modify, and delete DHCP reservations:

```sh
$ omada dhcp list
$ omada dhcp create --mac AA:BB:CC:11:22:33 --ip 192.168.1.100 --net-id <network-id> --name "my-device"
$ omada dhcp modify --mac AA:BB:CC:11:22:33 --ip 192.168.1.101
$ omada dhcp delete --mac AA:BB:CC:11:22:33
```

### VLANs

List LAN networks and the DHCP state reported by the controller:

```sh
$ omada vlan list
```

Use the existing port-profile command when inspecting switch VLAN profiles:

```sh
$ omada port-profiles
```

The listing includes the network ID needed by DHCP reservation commands; `--dump` additionally prints the raw model.

VLAN-only lifecycle follows the library's shared controller compatibility handling; it has no additional exact-version requirement. The wire contract was live-tested on controller **5.15.8.12**; this records test provenance, not a compatibility guarantee for every other controller. Routed LAN (`purpose=interface`) targets are rejected. Names accept up to 128 UTF-8 bytes without control characters; VLAN IDs accept 2–4090. VLAN 1 and primary/default/management networks are protected.

```sh
$ omada vlan create --name example-vlan --vlan-id 3990
$ omada vlan modify <network-id-or-exact-name> --name example-vlan-renamed
$ omada vlan delete <network-id-or-exact-name>
```

These commands **preview by default**, using reads for target/conflict validation but sending no mutation. Add `--apply` to execute after fresh validation:

```sh
$ omada vlan create --name example-vlan --vlan-id 3990 --apply
```

Creation uses `application=0` (switches and gateway) without routing or DHCP. Existing All/trunk profiles can carry the new VLAN; no subnet does **not** imply isolation. This command does not explicitly assign SSIDs, switch-port profiles/PVIDs or policies. Review dependencies before changing a VLAN ID or deleting a network; controller conflict checks remain authoritative.

The library provides typed `VlanCreate` and `VlanUpdate` requests in `tplink_omada_client.vlans`, read-only `preview_vlan_create/update/delete` helpers, and `OmadaSiteClient.create_vlan/update_vlan/delete_vlan`. Updates preserve existing writable settings and reject unknown controller fields. No-op updates do not write. Mutations return acknowledgements, so successful create/update results and deletion absence are verified by re-listing.

When applying a previously resolved network ID through the library, pass `by_id=True` to `update_vlan` or `delete_vlan` (also supported by their preview helpers). This fails if that ID disappears instead of treating it as another network's name. The CLI automatically uses this strict identity mode after its initial ID/name selection.

On a write timeout/disconnect or read-back failure, inspect the controller before retrying: a write may already have succeeded. There is no automatic write retry or broad cleanup at the lifecycle layer. To reverse an update, explicitly apply the old name/ID; to remove a created test network, preview deletion by its exact ID and explicitly apply it. Do not recreate a deleted network expecting restored IDs or dependencies. Routed LAN, gateway subnet and DHCP mutations remain a separate validation gate.

### ACLs (gateway, switch and access point)

Use `omada acl list` to inspect all families, or `--type gateway|switch|eap` to
select one. `show` displays the complete saved rule, including its direction,
conditions and switch attachment. These commands consume existing networks,
groups, SSIDs, schedules, ports and VPNs; they never create those resources.

```sh
omada acl list --type gateway
omada acl list --type switch --dump
omada acl show <rule-id> --type eap --id
```

**Every mutation previews by default.** Add `--apply` to execute; the command
re-reads the inspected target, references and family order before writing, then
verifies saved state. Preview and apply are separate invocations when you run the
command twice: the second invocation inspects current state, not a persisted
approval. Global `-t NAME` selects the normal configured controller/site.

Create examples below use placeholders for existing reference IDs. Replace them
with IDs from your controller and inspect the preview before adding `--apply`:

```sh
# Gateway: explicit traffic direction is required.
omada acl create --type gateway --name example-gateway --policy permit --protocol 6 \
  --source-type ip-group --source-id <source-ip-group-id> \
  --destination-type ip-group --destination-id <destination-ip-group-id> \
  --direction lan-to-wan

# Switch: explicit attachment is required; this selects one existing port.
omada acl create --type switch --name example-switch --policy permit --protocol 6 \
  --source-type ip-group --source-id <source-ip-group-id> \
  --destination-type ip-group --destination-id <destination-ip-group-id> \
  --binding-mode custom-ports --switch-port <switch-mac> 1

# Access point: matching existing SSID/network/group references defines scope.
omada acl create --type eap --name example-ap --policy permit --protocol 6 \
  --source-type ssid --source-id <ssid-id> \
  --destination-type ip-group --destination-id <destination-ip-group-id>
```

For **each** family (`gateway`, `switch`, `eap`), inspect and manage the saved
rule with the same ordinary commands. Substitute the chosen family and exact
rule/anchor IDs below. These examples still preview; add `--apply` deliberately:

```sh
omada acl show <rule-id> --type <family> --id
omada acl modify <rule-id> --type <family> --id --name renamed-example
omada acl move <rule-id> --type <family> --id --before <anchor-rule-id>
omada acl disable <rule-id> --type <family> --id
omada acl enable <rule-id> --type <family> --id
omada acl delete <rule-id> --type <family> --id
```

`--id` is strict for both the rule and move anchor: a vanished ID never falls
back to another rule's name. Without it, an exact ID or unambiguous exact name
is accepted. Move requires exactly one of `--before` and `--after`; it includes
disabled rules and uses the complete family's existing index slots.

#### Conditions and attachments

- Common fields: `--name` (up to 512 UTF-16 code units), `--policy deny|permit`,
  repeated `--protocol` (supported IANA numbers, or `all` alone),
  `--source-type`/`--destination-type` with repeated corresponding `--source-id`/
  `--destination-id`, and `--enabled`/`--no-enabled`. Run `omada acl create --help`
  for selector names. Family, capability, direction, address-family and
  same-site reference checks remain authoritative; not every selector or
  protocol is allowed in every family. Country selectors use canonical country
  names, not ISO codes. Group selectors validate the actual group kind.
- Gateway: repeat `--direction lan-to-lan|lan-to-wan`, `--wan-in <wan-id>` and
  `--vpn-in <vpn-id>` to replace the complete direction selection. Use
  `--state-mode auto|manual` and repeated `--state new|established|invalid|related`
  for connection states; `--syslog`/`--no-syslog` requires supported, configured
  remote logging when enabling; `--ipsec 0|1|2` follows controller support.
- Gateway/switch: `--schedule <schedule-id>` selects an existing schedule;
  `--clear-schedule` explicitly removes it. `--bi-directional` is create-only,
  where supported, and requires verification of both newly created rules.
- Switch attachments: `--binding-mode all-ports`; `custom-ports` with repeated
  `--switch-port MAC PORT`, `--switch-lag MAC LAG`,
  `--stack-port STACK MASTER_MAC UNIT/SLOT/PORT` or
  `--stack-lag STACK MASTER_MAC LAG`; `vlan` with `--vlan-network-id ID` or
  `--bridge-vlan NUMBER`; or `selected-vlan` with the VLAN selection and repeated
  `--switch-id MAC`/`--stack-id ID`. Existing port/LAG membership and device
  eligibility are checked. An edit can replace targets **within the saved
  attachment mode**, but cannot convert ports into VLAN attachment or vice
  versa. No implicit delete/recreate occurs.
- Switch EtherType: `--ether-type HEX` enables the supported hexadecimal match;
  `--no-ether-type` disables it. Family-inapplicable options are refused, even
  explicit false values, rather than silently ignored.

Omitted update options preserve current supported settings. Supplied collections
replace their entire corresponding collection; they do not append. False is an
explicit value, not omission. Unsupported or unknown writable fields cause a
refusal rather than being silently dropped. `--clear-schedule` is the explicit
schedule-clear operation; an empty selector collection is not an implicit broad
match and is accepted only for a selector that defines that representation.

#### Typed library and recovery

`tplink_omada_client.acl_models` provides frozen `GatewayAclCreate/Update`,
`SwitchAclCreate/Update`, `EapAclCreate/Update`, selectors, directions, bindings,
`AclFamily`, `AclIdentity`, previews and results. `OmadaSiteClient` exposes
`get_gateway_acls`, `get_switch_acls`, `get_eap_acls`, `get_acl_snapshot` and
`get_acl_references`, plus `preview_acl_create/update/delete/move` and explicit
write methods `create_acl`, `update_acl`, `delete_acl`, `move_acl`.

```python
from tplink_omada_client.acl_models import AclFamily, AclIdentity, EapAclUpdate

identity = AclIdentity(AclFamily.EAP, "existing-rule-id")
change = EapAclUpdate(enabled=False)
preview = await site.preview_acl_update(identity, change)  # reads only
# Inspect preview.before, preview.after, preview.warnings and preview.handoffs.
result = await site.update_acl(identity, change, expected=preview)  # explicit write
assert result.identities == (identity,)
```

Use `expected=preview` to bind an explicit write to an earlier library preview;
changed relevant state is refused. No-op edits and already-satisfied moves do
not write. Reads and writes share the library's existing controller compatibility
policy. The ACL contract was inspected in the installed **5.15.8.12** UI and
read-only API; mutation journeys are covered offline through the authenticated
wrapper and a synthetic controller. **Live ACL mutations and device forwarding
have not been certified**, and other versions are not guaranteed by that source
profile.

An ACL can interrupt management access. Known active management-denial matches
are refused, but incomplete topology is **not** proof of safety. Maintain an
independent recovery path before live policy, attachment or ordering changes.
The controller does not offer an atomic compare-and-swap here: another writer
can change policy after the final read. This client detects observed drift and
collateral saved changes, but provides no multi-writer transaction guarantee.

A successful result means verified **saved controller configuration**, not that
devices finished provisioning or packets were tested. If a dispatched write
cannot be verified, `AclWriteUncertain` retains its preview, attempt count,
acknowledgement state and any observed snapshot; the CLI exits nonzero without
reporting success. Cancellation propagates, with `acl_write_context` when a
write may have been dispatched. There is no ACL-layer automatic retry, rollback,
cleanup or consumer detachment; inherited authentication may redispatch, and
those attempts remain part of the uncertainty assessment.

After uncertainty, first list/show the exact family and IDs and compare them
with the preview. Do **not** blindly repeat a create, delete or reorder. If both
bidirectional records cannot be identified, inspect the complete family for
partial creation before deciding on a subsequent operation. Restore an old
configuration or order only through a separately reviewed explicit update/move;
delete an unwanted new rule only by its confirmed exact ID. Deleting a rule
cannot promise restoration of its original ID. Live testing and recovery need
the operator's explicit approved scope; these commands never arrange that scope
automatically.
### WireGuard interfaces and peers

`omada wireguard` manages the controller's WireGuard interfaces (also called servers) and peers. The interface/peer API was inspected on controller **5.15.8.12**; live list/status reads were confirmed. Writes are tested offline against that UI contract, not certified on live forwarding devices. See [the API contract](docs/wireguard-api.md) for version limits. Newer separate VPN-server/client policy APIs are not assumed compatible.

```sh
omada wireguard interface list
omada wireguard peer list
omada wireguard status
omada wireguard diagnose

# Create an interface/server. This previews; append --apply to write.
omada wireguard interface create --name remote --local-ip 10.90.0.1

# Generate a local client private key; prints only its public key.
omada wireguard keygen --output alice.key
omada wireguard peer create --name alice --interface remote \
  --private-key-file alice.key --allow-address 10.90.0.2/32

# Inspect or modify existing resources. Mutations preview unless --apply is added.
omada wireguard interface show remote
omada wireguard interface modify remote --listen-port 51821
omada wireguard peer modify alice --keepalive 25
omada wireguard peer disable alice
omada wireguard peer enable alice
omada wireguard peer delete alice
omada wireguard interface delete remote

# Export a client configuration using an explicitly supplied, matching client key.
omada wireguard peer export alice --private-key-file alice.key \
  --address 10.90.0.2/32 --endpoint vpn.example.org \
  --route 192.168.20.0/24 --dns 192.168.20.1 --output alice.conf
```

`server` is an alias for `interface`. The same interfaces and peers support site-to-site: specify the remote gateway's public key, remote LAN CIDRs with repeated `--allow-address`, and `--endpoint` plus `--endpoint-port` on the initiating side. DNS endpoints require controller support. Existing resources resolve by exact ID or unambiguous name; `--id` enforces exact-ID selection. Peer `--interface` selects an existing interface.

An empty controller list does not establish that the gateway has no WireGuard configuration. `wireguard diagnose` independently reads the gateway routing table and reports live `wg` interfaces and destinations alongside controller inventory counts. Those routes are evidence of running interfaces, not recovered peer names, keys, complete configuration, or handshake status. If controller interfaces are empty while gateway WireGuard routes remain, mutation previews and writes refuse to proceed. Resolve that controller/gateway mismatch before applying new configuration or reprovisioning; the CLI never restores or synchronizes it automatically.

Private and preshared keys are redacted from normal output and previews. `keygen` and `peer export` create new files with mode `0600` and refuse existing files or symlinks. The controller cannot recover a client's private key from its public key; retain each client key securely. Interface creation generates a server key locally if `--private-key-file` is omitted; a separate preview/apply invocation generates a new key each time. Cryptography's X25519 implementation derives public keys locally.

Updates preserve omitted options; explicit `--clear-endpoint`, `--clear-preshared-key`, or `--comment ''` clear optional peer fields. `--no-enabled` creates/updates a disabled resource. Interface deletion refuses attached peers; remove or reassign them explicitly first. No automatic cascade, rollback or write retry occurs. An uncertain write exits nonzero: inspect controller state before retrying. The client checks for observed drift but cannot provide an atomic controller transaction.

Export `--route` defines client destination routes; peer `--allow-address` defines addresses associated with that peer on the gateway. Neither substitutes for gateway ACL authorization. Use IP/IP-port groups and gateway ACLs to enforce VLAN/IP/port access restrictions. Successful writes verify saved configuration, not provisioning completion or packet forwarding.

Python access uses `site.wireguard`: `interfaces()`, `peers()`, `status()`, `show(kind, target)`, `preview_create/update/delete`, and `create/update/delete`. Typed requests and `WireGuardKind` live in `tplink_omada_client.wireguard`. Pass `expected=preview` to bind a write to the earlier inspected state. Read records expose redacted `.data`; `.raw_data` and preview `.payload` are explicit secret-bearing library accessors.

To see a list of all the available commands, run:

```sh
$ omada -h
```

You can set up multiple targets (controllers and sites), and specify the target with the `-t <NAME>` parameter.
If you don't specify a target, the default will be used, if that has been set.

The CLI is still young so if there is any functionality you need, please create an issue and let us know.

## Future

The available API surface is quite large. More of this could be exposed in the future.
There is an undocumented Websocket API which could potentially be used to get a stream of updates. However,
I'm not sure how fully featured this subscription channel is on the controller. It seems to be rarely used,
so probably doesn't include client connect/disconnect notifications.

The Omada platform is transitioning to a new OpenAPI API which this library will need to switch over to using
eventually. We will try to avoid breaking changes when this happens, but some will be unavoidable - particularly
authentication.

For now, we can use the OpenAPI endpoint with the old authentication style, just like the front-end UI does.
Eventually, we need to switch over to OAuth, but probably once all of the APIs have been migrated.

## Contributing

There is a VS Code development container, which sets up all of the requirements for running the package.

## License

MIT Open Source license.

### Controller HTTPS certificates

Upload a PFX certificate (prompts for its password if `--password` is omitted):

```sh
omada set-certificate controller.pfx
omada set-certificate controller.pfx --password ''
```

Upload a PEM certificate or certificate chain with its separate, unencrypted private key:

```sh
omada set-certificate fullchain.pem --key-file privkey.pem
```

The key option selects PEM automatically. Use `--format JKS` for a Java keystore:

```sh
omada set-certificate controller.jks --format JKS
```

In the Python API, existing `await client.set_certificate("controller.pfx", "password")`
calls continue to work. For PEM, use
`await client.set_certificate("fullchain.pem", key_file="privkey.pem")`;
for JKS, use `await client.set_certificate("controller.jks", "password", cert_type="JKS")`.
PEM does not prompt for a password and requires an unencrypted key. Key algorithm
support depends on the controller firmware. Rebooting the controller after upload to
apply the new certificate seems to be unnecessary, on version 6.3 at least.
