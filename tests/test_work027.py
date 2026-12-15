"""WORK027: PRE_CONSTRUCT multi-agent handoff + complexity-scaled budget.

Covers (per the WORK027 binding R): (a) optional validated handoff chain
rendered in ``render_agents_md``, backward-compatible (absent = byte-identical
legacy render/hash), and (b) deterministic ``complexity_budget`` scaling with
capped multipliers; an explicit caller budget wins.  Plus the lead's additive
seams: ``agents=[AgentSpec(...)]`` with disjoint-ownership validation,
``handoff_packet`` slicing in dependency order, and exact
``budget_allocation`` shares.  No REPL is built -- the packet API is the seam.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.canonical import canonical_bytes, canonical_json, sha256_hex, strict_loads
from core3.errors import ValidationError
from core3.models import KnowledgeRef
from core3.preconstruct import (
    BUDGET_DEFAULTS,
    BUDGET_TIERS,
    NEED_GRAPH_SCHEMA_VERSION,
    AgentSpec,
    budget_allocation,
    build_preconstruct,
    complexity_budget,
    dependency_order,
    handoff_packet,
    render_agents_md,
    write_preconstruct,
)
from helpers import cleanup, make_entry, tmp_root

# Legacy (pre-WORK027) pins, computed from the pre-change code path: the
# no-agents / no-handoff / no-auto-tier single-agent render and content hash
# must stay byte-identical.  The lead brief referenced a WORK018 pin
# (74200f10...) that does not exist in this workspace; these anchors are the
# real pre-change values measured on the shipped code.
LEGACY_NO_NEEDS_CONTENT_HASH = "6db0acbd19f3b793d243bf74ba96db55e777b62211da4c7f7d11b17f5a5668f9"
LEGACY_NO_NEEDS_AGENTS_MD_SHA256 = "4a87477b1b907d9fee5239db3682d0837a47f2bc70332e3e02d665dfe0b28877"
LEGACY_ONE_NEED_CONTENT_HASH = "fa05bf7c34876c75601fa61e51d0406137c4f2f85b8b8053d2a9767a66f3a426"
LEGACY_ONE_NEED_AGENTS_MD_SHA256 = "bb2a7d441179a2869afd7463f3265147029f3047ece5c7ae7abb84edcb2c9788"
LEGACY_KEYS = {
    "R", "need_graph", "context", "AGENTS_md", "acceptance", "core3_primary",
    "core3_tags", "budget", "checkpoint", "retry_cap", "owner_key",
    "verified_by", "p0_hash", "content_hash",
}


def _need(address: str, title: str, tags=(), knowledge=()):
    return make_entry(address=address, title=title, tags=tags, knowledge=knowledge)


class LegacyCompatTests(unittest.TestCase):
    """Absent agents/handoff/auto-tier => byte-identical legacy shape."""

    def test_no_needs_legacy_hash_and_render(self):
        built = build_preconstruct(result="done-state fixture", address="1.4.2", tags=("7.1.1",))
        self.assertEqual(built.content_hash, LEGACY_NO_NEEDS_CONTENT_HASH)
        self.assertEqual(
            hashlib.sha256(built.AGENTS_md.encode("utf-8")).hexdigest(),
            LEGACY_NO_NEEDS_AGENTS_MD_SHA256,
        )
        self.assertEqual(set(built.to_dict()), LEGACY_KEYS)
        self.assertNotIn("Multi-agent handoff", built.AGENTS_md)

    def test_one_need_legacy_hash_and_render(self):
        built = build_preconstruct(
            result="ship the router", address="1.2.2", tags=("1.3.3",),
            needs=[make_entry(address="1.2.2", title="Router")],
        )
        self.assertEqual(built.content_hash, LEGACY_ONE_NEED_CONTENT_HASH)
        self.assertEqual(
            hashlib.sha256(built.AGENTS_md.encode("utf-8")).hexdigest(),
            LEGACY_ONE_NEED_AGENTS_MD_SHA256,
        )
        self.assertEqual(set(built.to_dict()), LEGACY_KEYS)

    def test_explicit_empty_agents_is_legacy(self):
        plain = build_preconstruct(result="r", address="1.4.2")
        empty = build_preconstruct(result="r", address="1.4.2", agents=(), handoff=())
        self.assertEqual(plain.content_hash, empty.content_hash)
        self.assertEqual(plain.AGENTS_md, empty.AGENTS_md)

    def test_legacy_payload_without_content_hash_is_canonical(self):
        built = build_preconstruct(result="done-state fixture", address="1.4.2", tags=("7.1.1",))
        payload = built.to_dict(include_content_hash=False)
        self.assertEqual(hashlib.sha256(canonical_bytes(payload)).hexdigest(), built.content_hash)


class DependencyOrderTests(unittest.TestCase):
    def test_schema_version_pin(self):
        self.assertEqual(NEED_GRAPH_SCHEMA_VERSION, 2)

    def test_dependency_first_order(self):
        graph = {"1.1.2": ["1.1.1"], "1.1.1": [], "1.1.3": ["1.1.2", "1.1.1"]}
        self.assertEqual(dependency_order(graph), ["1.1.1", "1.1.2", "1.1.3"])

    def test_external_deps_are_leaves(self):
        # Tag-shaped external refs do not become nodes or constraints.
        self.assertEqual(dependency_order({"7.1.1": ["1.4.2", "1.6.1"]}), ["7.1.1"])

    def test_cycle_rejected(self):
        with self.assertRaises(ValidationError):
            dependency_order({"1.1.1": ["1.1.2"], "1.1.2": ["1.1.1"]})

    def test_self_dependency_rejected_on_build(self):
        with self.assertRaises(ValidationError):
            build_preconstruct(result="r", address="1.4.2", needs=[
                _need("1.1.1", "A", tags=("1.1.2",)),
                _need("1.1.2", "B", tags=("1.1.1",)),
            ])

    def test_seed_tag_cycle_is_not_a_fellow_need_cycle(self):
        # 1.4.2 tags 7.1.1 and 7.1.1 tags 1.4.2, but with only one mounted
        # need the fellow-need graph is a leaf -- must not raise.
        built = build_preconstruct(result="r", address="1.4.2", needs=[
            make_entry(address="1.4.2", title="PC", tags=("7.1.1",)),
        ])
        self.assertEqual(built.need_graph, {"1.4.2": ["7.1.1"]})


class AgentsValidationTests(unittest.TestCase):
    def _two_needs(self):
        return [_need("1.1.1", "A"), _need("1.1.2", "B")]

    def test_overlap_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            build_preconstruct(result="r", address="1.4.2", needs=self._two_needs(), agents=[
                AgentSpec("alice", owns=("1.1.1",)),
                AgentSpec("bob", owns=("1.1.1",)),
            ])
        self.assertIn("disjoint", str(ctx.exception))

    def test_overlap_via_dict_specs_rejected(self):
        with self.assertRaises(ValidationError):
            build_preconstruct(result="r", address="1.4.2", needs=self._two_needs(), agents=[
                {"name": "alice", "owns": ["1.1.2"]},
                {"name": "bob", "owns": ["1.1.2"]},
            ])

    def test_duplicate_agent_name_rejected(self):
        with self.assertRaises(ValidationError):
            build_preconstruct(result="r", address="1.4.2", agents=[
                AgentSpec("alice"), AgentSpec("alice"),
            ])

    def test_glob_owns_rejected(self):
        with self.assertRaises(ValidationError):
            AgentSpec("alice", owns=("1.1.*",))

    def test_agent_spec_dict_roundtrip(self):
        spec = AgentSpec.from_dict({"name": "alice", "role": "impl", "owns": ["1.1.2"], "budget_share": 7})
        self.assertEqual(spec.to_dict(), {"name": "alice", "role": "impl", "owns": ["1.1.2"], "budget_share": 7})


class HandoffChainTests(unittest.TestCase):
    def _built(self, **kw):
        return build_preconstruct(result="r", address="1.4.2", needs=[
            _need("1.1.1", "A"), _need("1.1.2", "B", tags=("1.1.1",)),
        ], **kw)

    def test_handoff_section_rendered(self):
        built = self._built(handoff=[{
            "from_agent": "alice", "to_agent": "bob",
            "checkpoint_ref": "ck-1", "need_graph": {"1.1.2": ["1.1.1"]},
        }])
        self.assertIn("## Multi-agent handoff", built.AGENTS_md)
        self.assertIn("alice", built.AGENTS_md)
        self.assertIn("bob", built.AGENTS_md)
        self.assertIn("ck-1", built.AGENTS_md)
        payload = built.to_dict()
        self.assertEqual(payload["handoff"][0]["from_agent"], "alice")
        self.assertEqual(payload["handoff"][0]["need_graph"], {"1.1.2": ["1.1.1"]})

    def test_handoff_chain_validation(self):
        with self.assertRaises(ValidationError):
            self._built(handoff=[{"from_agent": "a", "to_agent": "b", "bogus": 1}])
        with self.assertRaises(ValidationError):
            self._built(handoff=[{"from_agent": "", "to_agent": "b"}])
        with self.assertRaises(ValidationError):
            self._built(handoff=[{"from_agent": "a", "to_agent": "b",
                                  "need_graph": {"1.1.1": ["1.1.2"], "1.1.2": ["1.1.1"]}}])

    def test_agents_ownership_rendered(self):
        built = self._built(agents=[AgentSpec("alice", role="impl", owns=("1.1.1",)),
                                    AgentSpec("bob", owns=("1.1.2",))])
        self.assertIn("### Agent ownership", built.AGENTS_md)
        self.assertIn("alice", built.AGENTS_md)
        self.assertIn("owns", built.AGENTS_md)


class HandoffPacketTests(unittest.TestCase):
    def _built(self, **kw):
        pin = "a" * 64
        needs = [
            _need("1.1.1", "A", knowledge=[KnowledgeRef(ref="docs/a.md", sha256=pin)]),
            _need("1.1.2", "B", tags=("1.1.1",),
                  knowledge=[KnowledgeRef(ref="docs/b.md", sha256=pin)]),
            _need("1.1.3", "C", tags=("1.1.2",),
                  knowledge=[KnowledgeRef(ref="docs/c.md", sha256=pin)]),
        ]
        return build_preconstruct(result="ship it", address="1.4.2", needs=needs, **kw), needs

    def test_packet_slices_and_topo_order(self):
        built, needs = self._built(agents=[
            AgentSpec("alice", role="impl", owns=("1.1.3", "1.1.2")),
            AgentSpec("bob", owns=("1.1.1",)),
        ])
        packet = handoff_packet(built, "alice", entries=needs)
        self.assertEqual(packet["agent"], "alice")
        self.assertEqual(packet["role"], "impl")
        self.assertEqual(packet["R"], "ship it")
        # dependency order respected within the slice: 1.1.2 before 1.1.3
        self.assertEqual(packet["needs"], ["1.1.2", "1.1.3"])
        refs = [item["ref"] for item in packet["context"]]
        self.assertEqual(refs, ["docs/b.md", "docs/c.md"])
        self.assertEqual(packet["acceptance"], built.acceptance.to_dict())
        self.assertEqual(packet["tier"], "S")

    def test_packet_budget_share_pinned_and_derived(self):
        built, needs = self._built(agents=[
            AgentSpec("alice", owns=("1.1.2",), budget_share=4242),
            AgentSpec("bob", owns=("1.1.1", "1.1.3")),
        ])
        self.assertEqual(handoff_packet(built, "alice", entries=needs)["budget"], 4242)
        allocation = budget_allocation(built)
        self.assertEqual(
            handoff_packet(built, "bob", entries=needs)["budget"],
            allocation["1.1.1"] + allocation["1.1.3"],
        )

    def test_packet_unknown_agent_rejected(self):
        built, needs = self._built(agents=[AgentSpec("alice", owns=("1.1.1",))])
        with self.assertRaises(ValidationError):
            handoff_packet(built, "mallory", entries=needs)

    def test_single_agent_packet_is_whole_graph(self):
        built, needs = self._built()
        packet = handoff_packet(built, "anyone", entries=needs)
        self.assertEqual(packet["needs"], ["1.1.1", "1.1.2", "1.1.3"])
        self.assertEqual(packet["budget"], built.budget["U_max_tokens"])

    def test_packet_canonical_roundtrip(self):
        built, needs = self._built(agents=[AgentSpec("alice", owns=("1.1.1", "1.1.2"))])
        packet = handoff_packet(built, "alice", entries=needs)
        raw = canonical_bytes(packet)
        self.assertEqual(strict_loads(raw), packet)
        self.assertEqual(json.loads(canonical_json(packet)), packet)
        self.assertEqual(sha256_hex(raw), hashlib.sha256(raw).hexdigest())


class BudgetTests(unittest.TestCase):
    def test_tier_table(self):
        self.assertEqual(BUDGET_TIERS["S"], BUDGET_DEFAULTS)
        for tier, mult in (("M", 2), ("L", 4), ("XL", 8)):
            for key, amount in BUDGET_DEFAULTS.items():
                self.assertEqual(BUDGET_TIERS[tier][key], amount * mult)

    def test_small_fixture_is_S(self):
        profile = complexity_budget(need_count=1)
        self.assertEqual(profile["tier"], "S")
        self.assertEqual(profile["budget"], BUDGET_DEFAULTS)
        built = build_preconstruct(result="r", address="1.4.2", token_budget="auto")
        self.assertEqual(built.budget_tier, "S")
        self.assertEqual(built.budget, BUDGET_DEFAULTS)

    def test_large_fixture_is_XL_and_capped(self):
        profile = complexity_budget(need_count=40, depth=6, width=8, knowledge_bytes=200000)
        self.assertEqual(profile["tier"], "XL")
        self.assertEqual(profile["budget"], BUDGET_TIERS["XL"])
        huge = complexity_budget(need_count=5000, depth=99, width=99, knowledge_bytes=10**9)
        self.assertEqual(huge["tier"], "XL")  # cap: never beyond XL
        self.assertEqual(huge["budget"], BUDGET_TIERS["XL"])

    def test_monotonic_in_complexity(self):
        tiers = ["S", "M", "L", "XL"]
        scores = [complexity_budget(need_count=n)["score"] for n in (1, 5, 15, 40)]
        self.assertEqual(scores, sorted(scores))
        got = [complexity_budget(need_count=n)["tier"] for n in (1, 5, 15, 40)]
        indices = [tiers.index(t) for t in got]
        self.assertEqual(indices, sorted(indices))
        self.assertEqual(got[0], "S")
        self.assertEqual(got[-1], "XL")

    def test_explicit_budget_wins_over_auto(self):
        built = build_preconstruct(
            result="r", address="1.4.2", token_budget="auto",
            budget={"U_max_tokens": 5},
        )
        self.assertEqual(built.budget["U_max_tokens"], 5)
        self.assertEqual(built.budget_tier, "")
        self.assertNotIn("budget_tier", built.to_dict())

    def test_unknown_token_budget_mode_rejected(self):
        with self.assertRaises(ValidationError):
            build_preconstruct(result="r", address="1.4.2", token_budget="huge")

    def test_allocation_sums_exactly(self):
        built = build_preconstruct(result="r", address="1.4.2", needs=[
            _need("1.1.1", "A"), _need("1.1.2", "B", tags=("1.1.1",)),
            _need("1.1.3", "C", tags=("1.1.2", "1.1.1")),
        ])
        allocation = budget_allocation(built)
        self.assertEqual(set(allocation), {"1.1.1", "1.1.2", "1.1.3"})
        self.assertEqual(sum(allocation.values()), built.budget["U_max_tokens"])
        self.assertTrue(all(isinstance(v, int) and v >= 0 for v in allocation.values()))

    def test_allocation_no_needs_uses_primary(self):
        built = build_preconstruct(result="r", address="1.4.2")
        self.assertEqual(budget_allocation(built), {"1.4.2": built.budget["U_max_tokens"]})

    def test_auto_tier_stored_and_in_to_dict(self):
        needs = [_need(f"1.1.{i}", f"N{i}") for i in range(1, 16)]
        built = build_preconstruct(result="r", address="1.4.2", needs=needs, token_budget="auto")
        self.assertIn(built.budget_tier, BUDGET_TIERS)
        self.assertEqual(built.to_dict()["budget_tier"], built.budget_tier)
        self.assertEqual(built.budget, BUDGET_TIERS[built.budget_tier])


class WriteRoundtripTests(unittest.TestCase):
    def test_atomic_write_roundtrip_with_agents_and_handoff(self):
        root = tmp_root("work027-pc")
        try:
            built = build_preconstruct(
                result="r", address="1.4.2",
                needs=[_need("1.1.1", "A")],
                agents=[AgentSpec("alice", owns=("1.1.1",))],
                handoff=[{"from_agent": "alice", "to_agent": "bob", "checkpoint_ref": "ck"}],
                token_budget="auto",
            )
            target = root / "preconstruct.json"
            digest = write_preconstruct(built, target)
            self.assertEqual(digest, built.content_hash)
            payload = target.read_bytes()
            self.assertFalse(payload.endswith(b"\n"))
            reloaded = strict_loads(payload)
            self.assertEqual(reloaded["content_hash"], built.content_hash)
            self.assertEqual(reloaded["agents"][0]["name"], "alice")
            self.assertEqual(reloaded["handoff"][0]["to_agent"], "bob")
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
