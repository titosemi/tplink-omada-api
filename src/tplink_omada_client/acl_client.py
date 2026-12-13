"""Site-bound ACL inventory and management operations."""

import asyncio
from dataclasses import replace
from itertools import permutations
from typing import Any, cast

from .acl_models import (
    AclContext,
    AclCreate,
    AclFamily,
    AclIdentity,
    AclMutationResult,
    AclPreview,
    AclReferences,
    AclSnapshot,
    AclUpdate,
    ReferenceKind,
    _encode,
    _safe_id,
)
from .acl_references import read_acl_references
from .acls import (
    _family,
    _ordered_rules,
    _reference_stamp,
    _scope,
    build_acl_create,
    build_acl_delete,
    build_acl_move,
    build_acl_update,
    comparable_acl_configuration,
)
from .exceptions import AclWriteUncertain, RequestFailed
from .omadaapiconnection import OmadaApiConnection, _RequestObservation

_ACL_ENDPOINT = "setting/firewall/acls"


def _validate_match(row: dict) -> None:
    """Validate readable shape without interpreting future selector values."""
    for key in ("policy", "sourceType", "destinationType"):
        if type(row.get(key)) is not int:
            raise ValueError("Malformed ACL selector or action discriminator")
    for key in ("sourceIds", "destinationIds"):
        if not isinstance(row.get(key), list) or any(not isinstance(value, str) for value in row[key]):
            raise ValueError("Malformed ACL selector references")
    if not isinstance(row.get("protocols"), list) or any(type(value) is not int for value in row["protocols"]):
        raise ValueError("Malformed ACL protocol list")


def _validate_rule(row: Any, family: AclFamily, site_id: str) -> None:
    if not isinstance(row, dict):
        raise TypeError("Malformed ACL inventory record")
    _safe_id(row.get("id"))
    if type(row.get("type")) is not int or row["type"] != family:
        raise ValueError("ACL inventory returned a different family")
    if row.get("siteId", site_id) != site_id:
        raise ValueError("ACL inventory returned another site's rule")
    if not isinstance(row.get("name"), str) or type(row.get("index")) is not int or row["index"] < 0:
        raise ValueError("Malformed ACL name or priority slot")
    if "status" in row and type(row["status"]) is not bool:
        raise ValueError("Malformed ACL enabled state")
    _validate_match(row)


def _page_metadata(response: Any, page: int) -> dict:
    if not isinstance(response, dict) or not isinstance(response.get("data"), list):
        raise TypeError("Malformed ACL inventory page")
    for key in ("currentPage", "currentSize", "totalRows"):
        if type(response.get(key)) is not int:
            raise ValueError("Malformed ACL pagination metadata")
    if response["currentPage"] != page or response["totalRows"] < 0:
        raise ValueError("ACL inventory page did not advance safely")
    size = response["currentSize"]
    if size < 0 or (size == 0 and response["totalRows"] != 0) or len(response["data"]) > size:
        raise ValueError("Invalid ACL inventory page size")
    return {key: value for key, value in response.items() if key not in {"data", "currentPage", "currentSize"}}


def _without_index(data: dict) -> dict:
    return {key: value for key, value in data.items() if key != "index"}


def _verify_existing_rules(before: AclSnapshot, after: AclSnapshot, *, exclude: str | None = None) -> None:
    observed = {rule.id: rule.raw_data for rule in after.rules}
    for rule in before.rules:
        if rule.id == exclude:
            continue
        if rule.id not in observed or _without_index(rule.raw_data) != _without_index(observed[rule.id]):
            raise ValueError("Pre-existing ACL contents changed during creation")
    original_order = [rule.id for rule in _ordered_rules(before) if rule.id != exclude]
    current_order = [rule.id for rule in _ordered_rules(after) if rule.id in original_order]
    if original_order != current_order:
        raise ValueError("Pre-existing ACL relative order changed during creation")


def _create_configurations(preview: AclPreview) -> list[dict]:
    forward = preview.after
    if forward is None:
        raise ValueError("Create preview has no proposed saved configuration")
    forward.pop("biDirectional", None)
    if preview.expected_new_rules == 1:
        return [forward]
    reverse = {**forward, "sourceType": forward["destinationType"], "sourceIds": forward["destinationIds"],
               "destinationType": forward["sourceType"], "destinationIds": forward["sourceIds"]}
    reverse.pop("name")  # The source establishes reversal, not a reverse-name convention.
    return [forward, reverse]


def _matches_created(rows, configurations, family) -> bool:
    for row, expected in zip(rows, configurations, strict=True):
        actual = comparable_acl_configuration(row.raw_data, family)
        actual.pop("biDirectional", None)
        if "name" not in expected:
            actual.pop("name", None)
        if actual != expected:
            return False
    return True


def _verify_created(preview: AclPreview, after: AclSnapshot) -> tuple[AclIdentity, ...]:
    before = preview.snapshot
    if (after.context, after.family) != (before.context, before.family):
        raise ValueError("Post-create ACL scope changed")
    _verify_existing_rules(before, after)
    old_ids = {rule.id for rule in before.rules}
    created = [rule for rule in _ordered_rules(after) if rule.id not in old_ids]
    if len(created) != preview.expected_new_rules:
        raise ValueError("Missing, extra or ambiguous newly saved ACL identities")
    configurations = _create_configurations(preview)
    if not any(_matches_created(order, configurations, after.family) for order in permutations(created)):
        raise ValueError("Newly saved ACL conditions/bindings do not match the preview")
    return tuple(AclIdentity(after.family, rule.id) for rule in created)


def _verify_edited(preview: AclPreview, after: AclSnapshot) -> tuple[AclIdentity, ...]:
    identity = preview.identity
    if identity is None:
        raise ValueError("Edit preview lacks a bound identity")
    old = {rule.id: rule.raw_data for rule in preview.snapshot.rules}
    current = {rule.id: rule.raw_data for rule in after.rules}
    if old.keys() != current.keys():
        raise ValueError("ACL identity set changed during editing")
    for key, data in old.items():
        if key != identity.id and data != current[key]:
            raise ValueError("An unrelated ACL changed during editing")
    if current[identity.id]["index"] != old[identity.id]["index"]:
        raise ValueError("ACL priority changed during editing")
    if comparable_acl_configuration(current[identity.id], after.family) != preview.after:
        raise ValueError("Saved ACL conditions/bindings do not match the requested edit")
    return (identity,)


def _verify_moved(preview: AclPreview, after: AclSnapshot) -> tuple[AclIdentity, ...]:
    old = {rule.id: rule.raw_data for rule in preview.snapshot.rules}
    current = {rule.id: rule.raw_data for rule in after.rules}
    if old.keys() != current.keys():
        raise ValueError("ACL identities changed during relative placement")
    indexes = dict(zip((item.id for item in preview.proposed_chain),
                       (rule.index for rule in _ordered_rules(preview.snapshot)), strict=True))
    for identity, data in old.items():
        if _without_index(data) != _without_index(current[identity]) or current[identity]["index"] != indexes[identity]:
            raise ValueError("Complete saved ACL chain does not match the proposed placement")
    return tuple(item for item in preview.proposed_chain if old[item.id]["index"] != indexes[item.id])


def _verify_change(preview: AclPreview, after: AclSnapshot) -> tuple[AclIdentity, ...]:
    before = preview.snapshot
    if (after.context, after.family) != (before.context, before.family):
        raise ValueError("Post-write ACL scope changed")
    old_meta = {key: value for key, value in before.capabilities.items() if key != "totalRows"}
    new_meta = {key: value for key, value in after.capabilities.items() if key != "totalRows"}
    if old_meta != new_meta:
        raise ValueError("ACL capabilities/ownership changed during the operation")
    if preview.operation == "create":
        return _verify_created(preview, after)
    if preview.operation == "update":
        return _verify_edited(preview, after)
    if preview.operation == "move":
        return _verify_moved(preview, after)
    if preview.operation != "delete" or preview.identity is None:
        raise ValueError("Unsupported ACL verification operation")
    wanted = {rule.id for rule in before.rules} - {preview.identity.id}
    if {rule.id for rule in after.rules} != wanted:
        raise ValueError("ACL deletion was incomplete or affected other identities")
    _verify_existing_rules(before, after, exclude=preview.identity.id)
    return ()


def _clear_created_allocations(data: dict, identities: set[str]) -> None:
    """Discount only allocation to identities already verified as this create's saved result."""
    if data.get("oldFirmwareUsed") in identities:
        data.pop("oldFirmwareUsed")
    for member in data.get("member", ()):
        if isinstance(member, dict):
            _clear_created_allocations(member, identities)


def _created_allocation_references(references: AclReferences, identities: tuple[AclIdentity, ...]) -> AclReferences:
    entries = []
    owned = {identity.id for identity in identities}
    for entry in references.entries:
        if entry.kind in {ReferenceKind.SWITCH, ReferenceKind.STACK}:
            data = entry.data
            _clear_created_allocations(data, owned)
            entry = replace(entry, _data_json=_encode(data))
        entries.append(entry)
    return replace(references, entries=tuple(entries))


def _revalidate_preview(preview: AclPreview, request: AclCreate | AclUpdate | None, references: AclReferences) -> AclPreview:
    if preview.operation == "create" and request is not None:
        return build_acl_create(cast(AclCreate, request), preview.snapshot, references)
    if preview.identity is None:
        raise ValueError("ACL operation lacks a bound identity")
    if preview.operation == "update" and request is not None:
        return build_acl_update(preview.identity, cast(AclUpdate, request), preview.snapshot, references)
    if preview.operation == "delete":
        return build_acl_delete(preview.identity, preview.snapshot, references)
    if preview.operation == "move":
        _scope(preview.identity.family, preview.snapshot, references)
        return replace(preview, _reference_stamp=_reference_stamp([], references))
    raise ValueError("Unsupported ACL reference verification operation")


def _uncertainty(preview, observation, after) -> AclWriteUncertain:
    return AclWriteUncertain(preview, attempts=observation.attempt_count,
                             acknowledged=observation.acknowledged, observed=after)


def _raise_write_failure(error, preview, observation, after) -> None:
    if (isinstance(error, RequestFailed) and error.application_rejection
            and not observation.has_unresolved_attempt and not observation.acknowledged):
        raise RequestFailed(error._error_code, "ACL change rejected; no automatic retry was attempted",
                            application_rejection=True) from None
    raise _uncertainty(preview, observation, after) from None


class _AclOperations:
    """Private shared lifecycle; public callers use OmadaSiteClient."""

    def __init__(self, api: OmadaApiConnection, site_id: str):
        self._api = api
        self._site_id = _safe_id(site_id)

    async def references(self, family: AclFamily) -> AclReferences:
        """Read complete family-specific resource namespaces, without writes."""
        return await read_acl_references(self._api, self._site_id, family)

    async def preview_create(self, request: AclCreate) -> AclPreview:
        family = _family(request)
        snapshot = await self.snapshot(family)
        references = await self.references(family)
        return build_acl_create(request, snapshot, references)

    async def create(self, request: AclCreate, *, expected: AclPreview | None = None) -> AclMutationResult:
        preview = await self.preview_create(request)
        return await self._execute(preview, request=request, expected=expected)

    async def preview_update(self, identity: AclIdentity, request: AclUpdate) -> AclPreview:
        snapshot = await self.snapshot(identity.family)
        references = await self.references(identity.family)
        return build_acl_update(identity, request, snapshot, references)

    async def update(self, identity: AclIdentity, request: AclUpdate, *, expected: AclPreview | None = None) -> AclMutationResult:
        preview = await self.preview_update(identity, request)
        return await self._execute(preview, request=request, expected=expected)

    async def preview_delete(self, identity: AclIdentity) -> AclPreview:
        snapshot = await self.snapshot(identity.family)
        references = await self.references(identity.family)
        return build_acl_delete(identity, snapshot, references)

    async def delete(self, identity: AclIdentity, *, expected: AclPreview | None = None) -> None:
        preview = await self.preview_delete(identity)
        await self._execute(preview, expected=expected)

    async def preview_move(self, identity: AclIdentity, anchor: AclIdentity, *, before: bool) -> AclPreview:
        snapshot = await self.snapshot(identity.family)
        references = await self.references(identity.family)
        _scope(identity.family, snapshot, references)
        preview = build_acl_move(identity, anchor, before=before, snapshot=snapshot)
        return replace(preview, _reference_stamp=_reference_stamp([], references))

    async def move(self, identity: AclIdentity, anchor: AclIdentity, *, before: bool,
                   expected: AclPreview | None = None) -> AclMutationResult:
        preview = await self.preview_move(identity, anchor, before=before)
        return await self._execute(preview, expected=expected)

    async def _execute(self, preview: AclPreview, *, request: AclCreate | AclUpdate | None = None,
                       expected: AclPreview | None = None) -> AclMutationResult:
        if expected is not None and expected != preview:
            raise ValueError("ACL state/references changed since the inspected preview")
        if preview.no_op:
            return AclMutationResult((preview.identity,) if preview.identity is not None else (), preview.snapshot, no_op=True)
        observation, after = _RequestObservation(), None
        handoff = preview.handoffs[0]
        try:
            await self._api.request(handoff.method, self._api.format_url(handoff.endpoint, self._site_id),
                                    json=handoff.payload, observation=observation)
            if observation.has_unresolved_attempt or not observation.acknowledged:
                raise ValueError("ACL handoff history is unresolved")
            after = await self.snapshot(preview.snapshot.family)
            identities = _verify_change(preview, after)
            current_refs = await self.references(after.family)
            if preview.operation == "create" and after.family is AclFamily.SWITCH:
                current_refs = _created_allocation_references(current_refs, identities)
            revalidated = _revalidate_preview(preview, request, current_refs)
            if revalidated._reference_stamp != preview._reference_stamp:
                raise ValueError("Relevant ACL references changed during creation")
        except asyncio.CancelledError as error:
            if observation.attempt_count:
                context = _uncertainty(preview, observation, after)
                error.add_note(str(context))
                cast(Any, error).acl_write_context = context
            raise
        except Exception as error:
            if observation.attempt_count:
                _raise_write_failure(error, preview, observation, after)
            raise
        return AclMutationResult(identities, after)

    async def snapshot(self, family: AclFamily) -> AclSnapshot:
        """Collect the complete inventory and reject count/identity/scope drift."""
        if not isinstance(family, AclFamily):
            raise TypeError("Expected a named ACL family")
        rows: list[dict] = []
        identities: set[str] = set()
        metadata = None
        size = 100
        for page in range(1, 10001):
            response = await self._api.request("get", self._api.format_url(_ACL_ENDPOINT, self._site_id), params={
                "type": int(family), "currentPage": page, "currentPageSize": size,
            })
            observed = _page_metadata(response, page)
            if metadata is None:
                metadata = observed
            elif metadata != observed:
                raise ValueError("ACL inventory counts or capabilities changed between pages")
            for row in response["data"]:
                _validate_rule(row, family, self._site_id)
                if row["id"] in identities:
                    raise ValueError("Duplicate ACL identity across inventory pages")
                identities.add(row["id"])
                rows.append(row)
            total = metadata["totalRows"]
            if len(rows) > total or (len(rows) < total and not response["data"]):
                raise ValueError("Incomplete or inconsistent ACL inventory")
            if len(rows) == total:
                return AclSnapshot.from_data(AclContext.from_connection(self._api, self._site_id), family, rows, metadata)
            size = response["currentSize"]
        raise ValueError("ACL inventory exceeded the safe pagination bound")
