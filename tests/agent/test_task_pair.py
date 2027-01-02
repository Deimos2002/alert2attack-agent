from datetime import UTC, datetime, timedelta

import pytest

from alert2attack.agent.window_read import expand
from alert2attack.domain.events import Event, EventKind


def task_events():
    def start(n, name, parent=None, command=""):
        return Event(
            event_id=f"ev-{n:04d}", kind=EventKind.PROCESS_CREATE, host="test", user="operator",
            ts=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=n), pid=n,
            image="C:\\Windows\\System32\\" + name, command_line=command,
            ppid=parent.pid if parent else None, parent_image=parent.image if parent else None,
            parent_command_line=parent.command_line if parent else None,
        )

    logon = 'schtasks /create /tn "First" /sc onlogon /tr "cmd.exe /c demo.exe"'
    boot = 'schtasks /create /tn "Second" /sc onstart /ru system /tr "cmd.exe /c demo.exe"'
    remote = start(1, "winrshost.exe")
    shell = start(2, "cmd.exe", remote, f'cmd.exe /c "{logon} & {boot}"')
    return [remote, shell, start(3, "schtasks.exe", shell, logon), start(4, "schtasks.exe", shell, boot)]


def assess(events, index=2, omitted=None):
    t = events[index]
    answer = {"events": [{"id": t.event_id}], "act": "normal_work", "context": "routine", "confidence": "high"}
    return expand(answer, events, t, {}, {e.event_id for e in events if e != omitted})


@pytest.mark.parametrize("index", [2, 3])
def test_paired_remote_shell_tasks_require_all_records(index) -> None:
    events = task_events()
    result = assess(events, index)
    assert result["verdict"] == "malicious" and result["confidence"] == "medium"
    assert [i["evidence"][0] for i in result["timeline"]] == [e.event_id for e in events]
    assert "outcome is unknown" in result["summary"]
    for event in events:
        assert assess(events, index, event)["verdict"] != "malicious"


def test_single_local_or_unrelated_tasks_do_not_prove_persistence() -> None:
    remote, shell, first, second = task_events()
    assert assess([remote, shell, first])["verdict"] != "malicious"
    assert assess([shell, first, second], 1)["verdict"] != "malicious"
    for update in (
        {"user": "other"}, {"host": "other"}, {"parent_image": "other.exe"}, {"ppid": 8},
        {"pid": first.pid}, {"ts": second.ts + timedelta(microseconds=1)}, {"image": "unrelated.exe"},
    ):
        assert assess([remote, shell, first, second.model_copy(update=update)])["verdict"] != "malicious"
    reused = shell.model_copy(update={"event_id": "ev-0005", "ts": second.ts})
    assert assess([remote, shell, first, second, reused])["verdict"] != "malicious"
    inconsistent = shell.model_copy(update={"command_line": first.command_line})
    assert assess([remote, inconsistent, first, second])["verdict"] != "malicious"


@pytest.mark.parametrize(("old", "new"), [
    ("demo.exe", "other.exe"), ("onstart", "once"), ("/ru system", ""), ("Second", "First"),
    ("cmd.exe /c demo.exe", "updater.exe"), ("/create", "/delete"),
])
def test_task_commands_must_match_even_if_parent_lists_both(old, new) -> None:
    remote, shell, first, second = task_events()
    command = second.command_line.replace(old, new)
    shell = shell.model_copy(update={"command_line": shell.command_line.replace(second.command_line, command)})
    first = first.model_copy(update={"parent_command_line": shell.command_line})
    second = second.model_copy(update={"command_line": command, "parent_command_line": shell.command_line})
    assert assess([remote, shell, first, second])["verdict"] != "malicious"
