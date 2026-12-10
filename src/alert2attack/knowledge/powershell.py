"""Deterministic PowerShell -EncodedCommand decoder and indicator extraction. No LLM involved."""

import base64
import binascii
import re

from pydantic import BaseModel, Field

# PowerShell accepts any unambiguous prefix of -EncodedCommand; ``-e`` and ``-ec`` are the
# short forms attackers actually use. ``-ExecutionPolicy`` starts with ``-e`` too, hence the
# explicit alternation instead of a bare prefix match.
_ENC_FLAG_RE = re.compile(
    r"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
    r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+([A-Za-z0-9+/=]+|\S+)",
    re.IGNORECASE,
)
# A Base64 string literal inside the decoded script, e.g. FromBase64String('aAB0...').
_NESTED_B64_RE = re.compile(r"frombase64string\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]", re.IGNORECASE)
_USER_AGENT_RE = re.compile(r"['\"](Mozilla/[^'\"]{10,})['\"]")
# A quoted URI path ending in a server-side script: the C2 tasking/staging URI.
_URI_PATH_RE = re.compile(r"['\"](/[\w./-]*\.(?:php|aspx?|jsp|cgi)(?:\?[^'\"]*)?)['\"]", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[\w.:-]+", re.IGNORECASE)

# The user agent PowerShell Empire's HTTP listener ships with by default.
EMPIRE_DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko"


class Indicator(BaseModel):
    kind: str
    label: str
    value: str = ""
    high_severity: bool = False


class DecodeResult(BaseModel):
    encoded: bool
    decoded: str | None = None
    error: str | None = None
    indicators: list[Indicator] = Field(default_factory=list)


def _b64_utf16(payload: str) -> str:
    """Decode Base64 UTF-16LE, tolerating the missing ``=`` padding PowerShell itself accepts."""
    body = payload.rstrip("=")
    if len(body) % 4 == 1:
        raise ValueError(f"truncated Base64: {len(body)} characters cannot be a complete payload")
    raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    if len(raw) % 2:
        raise ValueError("odd byte count: not UTF-16LE")
    return raw.decode("utf-16-le")


def _deobfuscate(script: str) -> str:
    """Undo the cheap string tricks Empire-style launchers use: 'Scr'+'ipt' joins and backticks."""
    joined = re.sub(r"['\"]\s*\+\s*['\"]", "", script)
    return joined.replace("`", "").lower()


def extract_indicators(script: str) -> list[Indicator]:
    """Name what a decoded script does, from fixed patterns. Order is stable for citation."""
    flat = _deobfuscate(script)
    found: list[Indicator] = []
    if re.search(r"enablescriptblock(?:invocation)?logging['\"]?\]?\s*(?:=|,)\s*0", flat) or (
        "cachedgrouppolicysettings" in flat and "scriptblocklogging" in flat
    ):
        found.append(
            Indicator(
                kind="script_block_logging_disabled",
                label="disables PowerShell script-block logging",
                high_severity=True,
            )
        )
    if "amsiinitfailed" in flat or ("amsiutils" in flat and "nonpublic" in flat) or "amsiscanbuffer" in flat:
        found.append(Indicator(kind="amsi_bypass", label="AMSI bypass (amsiInitFailed)", high_severity=True))
    for nested in _NESTED_B64_RE.findall(script):
        try:
            text = _b64_utf16(nested)
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        url = _URL_RE.search(text)
        if url:
            found.append(Indicator(kind="c2_server", label="C2 server", value=url.group(0), high_severity=True))
    path = _URI_PATH_RE.search(script)
    if path:
        found.append(Indicator(kind="c2_path", label="C2 URI path", value=path.group(1), high_severity=True))
    ua = _USER_AGENT_RE.search(script)
    if ua:
        empire = ua.group(1) == EMPIRE_DEFAULT_USER_AGENT
        found.append(
            Indicator(
                kind="user_agent",
                label="PowerShell Empire default user agent" if empire else "hard-coded user agent",
                value=ua.group(1),
                high_severity=empire,
            )
        )
    if re.search(r"download(?:data|string|file)", flat) and re.search(r"\biex\b|invoke-expression", flat):
        found.append(Indicator(kind="download_execute", label="downloads and executes code in memory"))
    return found


def decode_powershell(command_line: str) -> DecodeResult:
    m = _ENC_FLAG_RE.search(command_line)
    if m is None:
        return DecodeResult(encoded=False)
    try:
        decoded = _b64_utf16(m.group(1))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        return DecodeResult(encoded=True, error=f"could not decode payload: {exc}")
    return DecodeResult(encoded=True, decoded=decoded, indicators=extract_indicators(decoded))
