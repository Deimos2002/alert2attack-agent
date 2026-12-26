"""Does a detection rule fire on an event? Covers the subset of Sigma the vendored rules use."""

from __future__ import annotations

from typing import Any

from alert2attack.domain.events import Event, EventKind
from alert2attack.knowledge.base import SigmaRule

_FIELDS = {
    "Image": "image",
    "CommandLine": "command_line",
    "TargetImage": "target_image",
    "TargetObject": "target_path",
    "Details": "details",
}
# The event a field is read from: an image name alone must not match every DLL a process loads.
_KINDS = {
    "TargetImage": EventKind.PROCESS_ACCESS,
    "TargetObject": EventKind.REGISTRY_SET,
    "Details": EventKind.REGISTRY_SET,
}


def _selection(selection: dict[str, Any], event: Event) -> bool:
    for key, wanted in selection.items():
        name, *modifiers = key.split("|")
        if event.kind is not _KINDS.get(name, EventKind.PROCESS_CREATE):
            return False
        value = str(getattr(event, _FIELDS[name]) or "").lower()
        values = [str(w).lower() for w in (wanted if isinstance(wanted, list) else [wanted])]
        if modifiers not in (["contains"], ["endswith"], ["contains", "all"]):
            raise ValueError(f"unsupported Sigma modifier in '{key}'")
        hits = [value.endswith(w) if modifiers == ["endswith"] else w in value for w in values]
        if not (all(hits) if modifiers[1:] else any(hits)):
            return False
    return True


def rule_matches(rule: SigmaRule, event: Event) -> bool:
    """True when every selection named in the rule's condition holds for the event."""
    names = rule.detection["condition"].split(" and ")
    return all(_selection(rule.detection[name.strip()], event) for name in names)
