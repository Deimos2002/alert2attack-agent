"""Drop persistence findings that rest only on Windows' own registry bookkeeping.

Windows records every program a user runs in a few registry keys: the Background
Activity Moderator (``Services\\bam\\State\\UserSettings``), UserAssist, the
Explorer shell caches. Sysmon logs each of those writes as a registry_set, and a
key path under ``Services\\`` looks like service persistence to a model. It is
not: nothing in these keys runs anything. Left in, such a claim reaches the
verdict floor as "persistence" and lifts the verdict on its own.

This runs before the floor. It removes a persistence claim or a persistence
technique only when every event it cites is one of these writes; a claim with
any other event behind it stays.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from alert2attack.domain.casefile import CaseFile, Claim, TechniqueClaim
from alert2attack.domain.events import Event, EventKind
from alert2attack.knowledge.base import KnowledgeBase

_BOOKKEEPING_KEYS = re.compile(
    r"\\services\\(?:bam|dam)\\(?:state\\)?usersettings\\"
    r"|\\explorer\\userassist\\"
    r"|\\explorer\\(?:slowcontextmenuentries|featureusage|recentdocs|runmru|typedpaths)\b"
    r"|\\shell\\bags(?:mru)?\\"
    r"|\\appcompatflags\\compatibility assistant\\store\b",
    re.IGNORECASE,
)


def is_bookkeeping_registry_write(event: Event) -> bool:
    return event.kind is EventKind.REGISTRY_SET and bool(_BOOKKEEPING_KEYS.search(event.target_path or ""))


def _only_bookkeeping(evidence: Iterable[str], events: dict[str, Event]) -> bool:
    cited = [events[eid] for eid in evidence if eid in events]
    return bool(cited) and all(is_bookkeeping_registry_write(e) for e in cited)


def drop_bookkeeping_persistence(
    case_file: CaseFile, events: Iterable[Event], knowledge: KnowledgeBase
) -> tuple[CaseFile, int]:
    """Return the case file without bookkeeping-only persistence, and how many items went."""
    by_id = {e.event_id: e for e in events}
    persistence: list[Claim] = [c for c in case_file.scope.persistence if not _only_bookkeeping(c.evidence, by_id)]

    def persistence_tactic(tech: TechniqueClaim) -> bool:
        rec = knowledge.technique(tech.technique_id)
        return rec is not None and "persistence" in rec.tactics

    techniques = [
        t for t in case_file.techniques if not (persistence_tactic(t) and _only_bookkeeping(t.evidence, by_id))
    ]
    dropped = len(case_file.scope.persistence) - len(persistence) + len(case_file.techniques) - len(techniques)
    if not dropped:
        return case_file, 0
    scope = case_file.scope.model_copy(update={"persistence": persistence})
    return case_file.model_copy(update={"scope": scope, "techniques": techniques}), dropped
