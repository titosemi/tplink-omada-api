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

Once you have successfully targeted a controller you can test that things are working by running:

```sh
$ omada devices
```
This will list all the devices being managed by your controller.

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

On a read-back failure, inspect the controller before retrying: a write may already have succeeded. There is no automatic write retry or broad cleanup at the lifecycle layer. To reverse an update, explicitly apply the old name/ID; to remove a created test network, preview deletion by its exact ID and explicitly apply it. Do not recreate a deleted network expecting restored IDs or dependencies. Routed LAN, gateway subnet and DHCP mutations remain a separate validation gate.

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
