"""Recorded activity that a model's explanation cannot override, and the near misses that must not count."""

from datetime import UTC, datetime, timedelta

import pytest

from alert2attack.agent.window_read import expand
from alert2attack.domain.events import Event, EventKind

LSASS = r"C:\Windows\System32\lsass.exe"
TOOL = r"C:\Program Files\Vendor\tool.exe"


def event(n, kind, seconds=0.0, **fields):
    base = {"host": "test", "user": "operator", "pid": 100, "image": TOOL}
    return Event(
        event_id=f"ev-{n:04d}", kind=kind, ts=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds),
        **(base | fields),
    )


def assess(events, trigger, act, cited=(), hidden=None):
    answer = {
        "events": [{"id": e.event_id} for e in (trigger, *cited)], "act": act, "context": "routine",
        "confidence": "high", "summary": "The tool ran.",
    }
    return expand(answer, events, trigger, {}, {e.event_id for e in events if e != hidden})


@pytest.fixture
def dump():
    read = event(1, EventKind.PROCESS_ACCESS, target_image=LSASS, target_pid=648, details="0x1fffff")
    return read, event(2, EventKind.FILE_CREATE, 1, target_path=r"C:\Windows\Temp\debug648.bin")


@pytest.mark.parametrize("act", ["copied_passwords", "normal_work", "unexplained"])
def test_file_named_after_the_lsass_pid_is_a_dump(dump, act) -> None:
    result = assess(list(dump), dump[0], act)
    assert result["verdict"] == "malicious" and result["confidence"] == "medium"
    assert [i["evidence"] for i in result["timeline"]] == [["ev-0001"], ["ev-0002"]]
    assert assess(list(dump), dump[0], act, hidden=dump[1])["verdict"] != "malicious"


@pytest.mark.parametrize("update", [
    {"target_path": r"C:\Windows\Temp\debug6480.bin"}, {"target_path": r"C:\648\debug.bin"}, {"pid": 101},
    {"host": "other"}, {"image": "other.exe"}, {"ts": datetime(2025, 1, 1, tzinfo=UTC)},
    {"ts": datetime(2026, 1, 1, 1, tzinfo=UTC)},
])
def test_unrelated_file_is_not_a_dump(dump, update) -> None:
    read, file = dump
    assert assess([read, file.model_copy(update=update)], read, "copied_passwords")["verdict"] == "suspicious"


def test_dump_needs_read_rights_and_the_same_process(dump) -> None:
    read, file = dump
    for update in ({"details": "0x1000"}, {"target_pid": None}, {"target_pid": 4}):
        changed = read.model_copy(update=update)
        assert assess([changed, file], changed, "copied_passwords")["verdict"] != "malicious"
    short = read.model_copy(update={"target_pid": 64})
    renamed = file.model_copy(update={"target_path": r"C:\Windows\Temp\report64.txt"})
    assert assess([short, renamed], short, "copied_passwords")["verdict"] != "malicious"
    reused = event(3, EventKind.PROCESS_CREATE, 0.5)
    assert assess([read, file, reused], read, "copied_passwords")["verdict"] != "malicious"


SCRIPT_HOSTS = [
    (r"C:\Windows\System32\rundll32.exe", r'rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";a.Run("x")'),
    (r"C:\Windows\System32\rundll32.exe", r'rundll32.exe about:"\..\mshtml,RunHTMLApplication "<script>'),
    (r"C:\Windows\SysWOW64\mshta.exe", 'mshta.exe "vbscript:Close(Execute(1))"'),
    (r"C:\Windows\System32\mshta.exe", 'mshta.exe "about:<hta:application><script>"'),
]


def launch(image, command):
    start = event(1, EventKind.PROCESS_CREATE, image=image, command_line=command, ppid=50,
                  parent_image=r"C:\Windows\System32\wbem\WmiPrvSE.exe")
    shell = event(2, EventKind.PROCESS_CREATE, 1, pid=101, ppid=100, parent_image=image,
                  image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", command_line="powershell.exe")
    return start, shell


@pytest.mark.parametrize(("image", "command"), SCRIPT_HOSTS)
def test_inline_script_that_starts_a_shell_is_outside_code(image, command) -> None:
    start, shell = launch(image, command)
    for act in ("normal_work", "unexplained"):
        result = assess([start, shell], start, act)
        assert result["verdict"] == "malicious" and result["confidence"] == "medium"
        assert [i["evidence"] for i in result["timeline"]] == [["ev-0001"], ["ev-0002"]]
        assert assess([start, shell], start, act, hidden=shell)["verdict"] != "malicious"
    for update in (
        {"ppid": 9}, {"host": "other"}, {"parent_image": "other.exe"}, {"image": r"C:\Windows\System32\notepad.exe"},
        {"ts": shell.ts + timedelta(seconds=9)}, {"ts": start.ts - timedelta(seconds=1)},
    ):
        assert assess([start, shell.model_copy(update=update)], start, "normal_work")["verdict"] != "malicious"


@pytest.mark.parametrize(("image", "command"), [
    (r"C:\Windows\System32\rundll32.exe", r"rundll32.exe C:\Windows\System32\mshtml.dll,PrintHTML about:blank"),
    (r"C:\Windows\System32\mshta.exe", r'mshta.exe "C:\Program Files\Vendor\setup.hta"'),
    (r"C:\Windows\System32\mshta.exe", r'mshta.exe "C:\Vendor\about:me.hta"'),
    (r"C:\Users\me\mshta.exe", 'mshta.exe "vbscript:Close(Execute(1))"'),
])
def test_other_launches_still_go_to_a_person(image, command) -> None:
    start, shell = launch(image, command)
    assert assess([start, shell], start, "normal_work")["verdict"] != "malicious"


def scan(n=5, **fields):
    read = event(1, EventKind.PROCESS_ACCESS, target_image=LSASS, target_pid=648, details="0x1410")
    others = [
        event(i + 2, EventKind.PROCESS_ACCESS, 0.1, target_pid=700 + i, details="0x1410",
              target_image=r"C:\Windows\System32\svchost.exe")
        for i in range(n)
    ]
    return [read.model_copy(update=fields), *(e.model_copy(update=fields) for e in others)]


def test_installed_program_reading_many_processes_is_not_an_attack_on_lsass() -> None:
    events = scan()
    result = assess(events, events[0], "attempted_abuse", events[1:2])
    assert result["verdict"] == "suspicious" and result["confidence"] == "medium"
    assert "5 other processes" in result["summary"]


def test_targeted_or_unexplained_readers_keep_the_finding() -> None:
    def verdict(events):
        return assess(events, events[0], "attempted_abuse", events[1:2])["verdict"]

    assert verdict(scan(4)) == "malicious"
    for image in (r"C:\Users\me\tool.exe", r"C:\Program Files\..\Users\me\tool.exe", r"C:\Windows\Temp\tool.exe"):
        assert verdict(scan(image=image)) == "malicious"
    events = scan()
    for update in ({"details": "0x1000"}, {"target_pid": 700}, {"pid": 9}, {"ts": events[0].ts + timedelta(seconds=5)}):
        assert verdict([events[0], *(e.model_copy(update=update) for e in events[1:])]) == "malicious"
    dumped = event(20, EventKind.FILE_CREATE, 1, target_path=r"C:\Windows\Temp\out.dmp")
    assert verdict([*events, dumped]) == "malicious"
    shell = event(21, EventKind.PROCESS_CREATE, 2, pid=300, ppid=100, parent_image=TOOL,
                  image=r"C:\Windows\System32\cmd.exe", command_line="cmd.exe /c whoami")
    assert verdict([*events, shell]) == "malicious"
