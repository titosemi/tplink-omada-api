"""Relative placement uses existing complete-family slots, not page row numbers."""

from test_acl_builders import eap_row, snapshot

from tplink_omada_client.acl_models import AclFamily, AclIdentity


def chain():
    return snapshot(2, [eap_row(id="a", index=4), eap_row(id="b", index=17, status=False),
                        eap_row(id="c", index=93), eap_row(id="d", index=105, status=False)])


def test_move_projects_every_identity_into_the_existing_sparse_slots():
    from tplink_omada_client import acls

    builder = acls.build_acl_move
    assert callable(builder), "Relative placement preview is missing"
    identity, anchor = AclIdentity(AclFamily.EAP, "c"), AclIdentity(AclFamily.EAP, "a")
    state = chain()
    preview = builder(identity, anchor, before=True, snapshot=state)
    assert tuple(item.id for item in preview.proposed_chain) == ("c", "a", "b", "d")
    assert preview.handoffs[0].endpoint == "cmd/acls/modifyIndex"
    assert preview.handoffs[0].method == "post"
    assert preview.handoffs[0].payload == {"type": 2, "indexes": {"c": 4, "a": 17, "b": 93, "d": 105}}
    assert preview.after is not None and preview.before is not None
    assert preview.after["index"] == 4
    assert preview.before["index"] == 93
    assert state.rules[1].enabled is False


def test_already_adjacent_placement_is_a_bound_noop():
    from tplink_omada_client import acls

    builder = acls.build_acl_move
    assert callable(builder), "Relative placement preview is missing"
    preview = builder(AclIdentity(AclFamily.EAP, "b"), AclIdentity(AclFamily.EAP, "a"),
                      before=False, snapshot=chain())
    assert preview.no_op and preview.handoffs == ()
    assert tuple(item.id for item in preview.proposed_chain) == ("a", "b", "c", "d")
