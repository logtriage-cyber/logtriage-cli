# Synced from the LogTriage service (https://logtriage.app). Edits made here are
# overwritten on the next sync; see 'Contributing' in README.md.
"""
Windows Security and Sysmon events exported as JSON (or CSV with an event ID column).

2026-11-26: a customer's Windows Security and Sysmon events arrived as JSON and were read
by the generic JSON reader — times and addresses, but not one event ID, logon type or
command line — so every event scored 3 and the report said "Low-Risk Activity". Windows
events reach people as JSON from many tools, so each record is mapped onto Microsoft's own
shape (event ID, SystemTime, Computer, provider, channel, EventData by Microsoft's field
names) and read by the XML parsers' per-event code (parser_evtx.event_from_fields,
parser_sysmon.sysmon_event_from_fields): an event scores the same however it was exported.

Shapes, each as its tool documents or writes it (vendor examples in tests/vendor_examples/):
- evtx_dump / pyevtx-rs (github.com/omerbenamram/evtx): {"Event": {"System": ..., "EventData": {...}}},
  XML attributes under "#attributes" or "<Name>_attributes"; XML-to-JSON converters ("@Name", "#text").
- Winlogbeat / Elastic Agent: "winlog": {"event_id", "event_data", "provider_name", "computer_name",
  "channel"} beside "@timestamp" (Elastic's system.security pipeline test inputs).
- NXLog im_msvistalog to_json() (docs.nxlog.co): flat; EventID, EventTime, Hostname, SourceName,
  Channel and the EventData fields at the top level under Microsoft's names.
- Log Analytics / Microsoft Sentinel SecurityEvent rows (JSON, or the portal's CSV download):
  EventID, TimeGenerated, Computer, EventSourceName, Channel; columns named as EventData fields.
- Get-WinEvent | ConvertTo-Json: Id, TimeCreated ("/Date(ms)/" in Windows PowerShell 5.1),
  MachineName, ProviderName, LogName and Properties [{Value}] in the event template's order
  (windows_fields.py).
- Other flat exports whose names differ from Microsoft's in case and separators only
  (event_id, logon_type, command_line) or drop the "Name" suffix (target_user, new_process).

The free analyzer applies the same rules: marketing/src/lib/analyzer/winjson.mjs.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from logtriage.parsers import json_input
from logtriage.parsers.parser_evtx import event_from_fields
from logtriage.parsers.parser_sysmon import sysmon_event_from_fields
from logtriage.parsers.windows_fields import SECURITY_FIELDS, SYSMON_FIELDS
from logtriage.parsers.windows_rendered import eventviewer_record, is_eventviewer_header
from logtriage.models import LogEvent


def norm_key(key: Any) -> str:
    """"Target_User-Name" -> "targetusername"; the portal's "TimeGenerated [UTC]" -> "timegenerated"."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\s*\[utc\]$", "", str(key).lower()))


_SECURITY_NAMES: dict[str, str] = {norm_key(n): n for names in SECURITY_FIELDS.values() for n in names}
_SYSMON_NAMES: dict[str, str] = {norm_key(n): n for names in SYSMON_FIELDS.values() for n in names}
# Data names read on events outside the catalogued ones (System 7045/104, 4697, 4740, groups, Kerberos).
for _n in ("ServiceName", "ServiceFileName", "ImagePath", "AccountName", "StartType", "ServiceType", "TaskName",
           "TaskContent", "MemberName", "MemberSid", "PrivilegeList", "Workstation", "FailureCode", "PreAuthType",
           "TicketEncryptionType", "TicketOptions", "Hashes", "LogonProcessName", "CallerProcessName"):
    _SECURITY_NAMES.setdefault(norm_key(_n), _n)

# Event Viewer's labels and Microsoft's names without the "Name" suffix; each maps to one field.
_SECURITY_ALIASES = {
    "targetuser": "TargetUserName", "subjectuser": "SubjectUserName", "targetdomain": "TargetDomainName",
    "subjectdomain": "SubjectDomainName", "newprocess": "NewProcessName", "parentprocess": "ParentProcessName",
    "creatorprocessname": "ParentProcessName", "processcommandline": "CommandLine", "sourcenetworkaddress": "IpAddress",
    "sourceip": "IpAddress", "srcip": "IpAddress", "clientip": "IpAddress", "sourceport": "IpPort",
    "privileges": "PrivilegeList", "callerprocessname": "ProcessName", "accountforwhichlogonfailed": "TargetUserName",
}
_SYSMON_ALIASES = {
    "parentprocess": "ParentImage", "srcip": "SourceIp", "dstip": "DestinationIp", "destip": "DestinationIp",
    "dstport": "DestinationPort", "destport": "DestinationPort",
}
_TARGET_IS_USER = {4624, 4625, 4634, 4647, 4648, 4740, 4768, 4769, 4771, 4776, 4767}

_EVENT_ID_KEYS = {"eventid", "eventcode", "sysmoneventid", "winlogeventid"}
_TIME_KEYS = ("timecreated", "systemtime", "eventtime", "timegenerated", "timestamp", "time", "datetime", "date",
              "eventreceivedtime")
_COMPUTER_KEYS = ("computer", "computername", "hostname", "machinename", "host")
_PROVIDER_KEYS = ("providername", "provider", "sourcename", "eventsourcename")
_CHANNEL_KEYS = ("channel", "logname")
_RECORD_KEYS = ("eventrecordid", "recordid", "recordnumber")
_FRAME_KEYS = {
    *_EVENT_ID_KEYS, "id", *_TIME_KEYS, *_COMPUTER_KEYS, *_PROVIDER_KEYS, *_CHANNEL_KEYS, *_RECORD_KEYS,
    "message", "eventdata", "properties", "keywords", "level", "task", "opcode", "version", "qualifiers",
    "leveldisplayname", "opcodedisplayname", "taskdisplayname", "keywordsdisplaynames", "providerid", "providerguid",
    "processid", "threadid", "executionprocessid", "executionthreadid", "userid", "activityid", "relatedactivityid",
    "containerlog", "matchedqueryids", "bookmark", "eventtype", "severity", "severityvalue", "levelvalue", "taskvalue",
    "opcodevalue", "sourcemoduletype", "sourcemodulename", "category", "accounttype", "domain",
}
_SYSMON_ONLY = {"processguid", "utctime", "parentimage", "parentprocessguid", "targetfilename", "queryname",
                "imageloaded", "sourceprocessguid", "targetprocessguid", "destinationhostname"}
_ENVELOPES = ("events", "value", "records", "Records", "hits.hits", "data", "rows", "results")


@dataclass
class WinRecord:
    event_id: int
    time: str | None
    computer: str
    provider: str
    channel: str
    data: dict[str, str] = field(default_factory=dict)

    @property
    def sysmon(self) -> bool:
        return "sysmon" in self.provider.lower() or "sysmon" in self.channel.lower()


def _obj(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def value_text(v: Any) -> str:
    """A value as the XML export would print it."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "\n".join(value_text(x) for x in v)
    if isinstance(v, dict):
        for key in ("#text", "Value", "value"):  # evtx_dump text nodes; Get-WinEvent SecurityIdentifier
            if key in v:
                return value_text(v[key])
        return str(v)
    return str(v)


def _event_id(v: Any) -> int | None:
    text = value_text(v).strip()
    return int(text) if re.fullmatch(r"\d{1,5}", text) and 1 <= int(text) <= 65535 else None


_US_TIME = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4}),? (\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))? ?([AP]M)$", re.I)


def time_text(v: Any) -> str | None:
    """A time as UTC ISO text (at most six fraction digits): Windows PowerShell's "/Date(ms)/",
    epoch numbers, the Log Analytics portal's "11/20/2026, 12:00:03.000 PM" and ISO strings."""
    if v is None or v == "":
        return None
    if isinstance(v, dict):
        attrs = _obj(v.get("#attributes"))
        inner = attrs.get("SystemTime", v.get("@SystemTime", v.get("SystemTime", v.get("DateTime", v.get("value")))))
        return time_text(inner)
    s = value_text(v).strip()
    when: datetime | None = None
    if m := re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", s):
        when = datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
    elif re.fullmatch(r"\d{10}(?:\d{3})?(?:\.\d+)?", s):
        n = float(s)
        when = datetime.fromtimestamp(n if n < 1e12 else n / 1000, tz=timezone.utc)
    elif m := _US_TIME.match(s):
        hour = int(m.group(4)) % 12 + (12 if m.group(8).upper() == "PM" else 0)
        micro = int(((m.group(7) or "") + "000000")[:6])
        when = datetime(int(m.group(3)), int(m.group(1)), int(m.group(2)), hour, int(m.group(5)), int(m.group(6)),
                        micro, tzinfo=timezone.utc)
    else:
        iso = s.replace(" ", "T", 1) if re.match(r"\d{4}-\d{2}-\d{2} \d", s) else s
        iso = re.sub(r"(\.\d{6})\d+", r"\1", iso.replace("Z", "+00:00").replace("z", "+00:00"))
        try:
            when = datetime.fromisoformat(iso)
        except ValueError:
            return s
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _attrs(parent: dict[str, Any], key: str) -> dict[str, Any]:
    el = parent.get(key)
    out: dict[str, Any] = dict(parent.get(f"{key}_attributes") or {})
    if isinstance(el, dict):
        out.update(el.get("#attributes") or {})
        out.update({k[1:]: v for k, v in el.items() if k.startswith("@")})
    return out


def _event_data(ed: Any) -> dict[str, str]:
    data: dict[str, str] = {}
    if not isinstance(ed, dict):
        return data
    if "Data" in ed:
        items = ed["Data"] if isinstance(ed["Data"], list) else [ed["Data"]]
        for d in items:
            if isinstance(d, dict):
                name = d.get("@Name") or (d.get("#attributes") or {}).get("Name") or d.get("Name")
                if name:
                    data[str(name)] = value_text(d.get("#text", ""))
    for k, v in ed.items():
        if k == "Data" or k.startswith(("#", "@")) or k.endswith("_attributes"):
            continue
        data[k] = value_text(v)
    return data


def _user_data(ud: Any) -> dict[str, str]:
    data: dict[str, str] = {}
    if not isinstance(ud, dict):
        return data
    for k, child in ud.items():
        if k.startswith("#") or k.endswith("_attributes") or not isinstance(child, dict):
            continue
        for f, v in child.items():
            if f.startswith(("#", "@")) or f.endswith("_attributes"):
                continue
            if not isinstance(v, (dict, list)) or (isinstance(v, dict) and "#text" in v):
                data[f] = value_text(v)
    return data


def _from_event_object(ev: dict[str, Any]) -> WinRecord | None:
    system = ev.get("System")
    if not isinstance(system, dict):
        return None
    event_id = _event_id(system.get("EventID"))
    if event_id is None:
        return None
    provider = _attrs(system, "Provider").get("Name") or (system.get("Provider") if isinstance(system.get("Provider"), str) else "")
    return WinRecord(
        event_id=event_id,
        time=time_text(_attrs(system, "TimeCreated").get("SystemTime") or system.get("TimeCreated")),
        computer=value_text(system.get("Computer")).strip(),
        provider=value_text(provider),
        channel=value_text(system.get("Channel")).strip(),
        data={**_user_data(ev.get("UserData")), **_event_data(ev.get("EventData"))},
    )


def _from_winlog(r: dict[str, Any]) -> WinRecord | None:
    w = _obj(r.get("winlog"))

    def get(k: str) -> Any:
        return w.get(k, r.get(f"winlog.{k}"))

    event = _obj(r.get("event"))
    event_id = _event_id(get("event_id") if get("event_id") is not None else event.get("code", r.get("event.code")))
    if event_id is None:
        return None
    data: dict[str, str] = {}
    for src in (get("user_data"), get("event_data")):
        if isinstance(src, dict):
            data.update({k: value_text(v) for k, v in src.items()})
    for k, v in r.items():
        if k.startswith("winlog.event_data."):
            data[k[len("winlog.event_data."):]] = value_text(v)
    host = _obj(r.get("host"))
    return WinRecord(
        event_id=event_id,
        time=time_text(r.get("@timestamp") or get("time_created")),
        computer=value_text(get("computer_name") or host.get("name") or r.get("host.name")).strip(),
        provider=value_text(get("provider_name") or event.get("provider") or r.get("event.provider")),
        channel=value_text(get("channel")).strip(),
        data=data,
    )


def _from_flat(r: dict[str, Any]) -> WinRecord | None:
    keys: dict[str, str] = {}
    for k in r:
        keys.setdefault(norm_key(k), k)
    get_winevent = "id" in keys and any(k in keys for k in ("providername", "logname", "machinename"))
    id_key = next((k for k in keys if k in _EVENT_ID_KEYS), "id" if get_winevent else None)
    if id_key is None:
        return None
    event_id = _event_id(r[keys[id_key]])
    if event_id is None:
        return None

    def first(want: tuple[str, ...]) -> str | None:
        return next((keys[w] for w in want if w in keys), None)

    provider_key, channel_key, computer_key = first(_PROVIDER_KEYS), first(_CHANNEL_KEYS), first(_COMPUTER_KEYS)
    provider_val = r.get(provider_key) if provider_key else None
    if isinstance(provider_val, dict):
        provider_val = provider_val.get("Name") or provider_val.get("@Name") or (provider_val.get("#attributes") or {}).get("Name")
    provider = value_text(provider_val)
    channel = value_text(r.get(channel_key)) if channel_key else ""
    sysmon = ("sysmon" in provider.lower() or "sysmon" in channel.lower() or any("sysmon" in k for k in keys)
              or (not provider and event_id <= 29 and sum(1 for k in keys if k in _SYSMON_ONLY) >= 2))
    names = _SYSMON_NAMES if sysmon else _SECURITY_NAMES
    aliases = _SYSMON_ALIASES if sysmon else _SECURITY_ALIASES

    data: dict[str, str] = {}
    known = 0
    for nk, k in keys.items():
        if nk == id_key or (nk in _FRAME_KEYS and not (sysmon and nk == "utctime")):
            continue
        name = names.get(nk) or aliases.get(nk)
        if name is None and nk in ("user", "username"):
            name = "User" if sysmon else ("TargetUserName" if event_id in _TARGET_IS_USER else "SubjectUserName")
        if name:
            data.setdefault(name, value_text(r[k]))
            known += 1
    ed_key = keys.get("eventdata")
    if ed_key and isinstance(r[ed_key], dict):
        for k, v in _event_data(r[ed_key]).items():
            if k not in data:
                data[k] = v
                known += 1
    props_key = keys.get("properties")
    if props_key and isinstance(r[props_key], list):
        template = (SYSMON_FIELDS if sysmon else SECURITY_FIELDS).get(event_id)
        values = [value_text(v) for v in r[props_key]]
        if template and len(values) <= len(template):
            for name, value in zip(template, values):
                if name not in data:
                    data[name] = value
                    known += 1

    computer = value_text(r.get(computer_key)).strip() if computer_key else ""
    if not provider and not channel and not computer and known < 2:
        return None
    if known == 0 and not provider and not channel:
        return None
    time_key = first(_TIME_KEYS) or (keys.get("utctime") if sysmon else None)
    return WinRecord(
        event_id=event_id,
        time=time_text(r.get(time_key)) if time_key else None,
        computer=computer,
        provider=provider or ("Microsoft-Windows-Sysmon" if sysmon else ""),
        channel=channel,
        data=data,
    )


_STATUS_FIELDS = ("Status", "SubStatus", "FailureCode")


def _hex_statuses(w: WinRecord | None) -> WinRecord | None:
    """Get-WinEvent gives Status / SubStatus as numbers (3221225578); every other export and the
    code lookups use Microsoft's hex form (0xc000006a)."""
    if w is not None:
        for name in _STATUS_FIELDS:
            value = w.data.get(name, "").strip()
            if re.fullmatch(r"-?\d+", value):
                w.data[name] = f"0x{int(value) & 0xFFFFFFFF:x}"
    return w


def win_record(r: Any) -> WinRecord | None:
    """One exported record in Microsoft's shape, or None when it is not a Windows event."""
    if not isinstance(r, dict):
        return None
    if isinstance(r.get("_source"), dict) and "_index" in r:  # Elasticsearch hits
        r = r["_source"]
    if isinstance(r.get("Event"), dict) and isinstance(r["Event"].get("System"), dict):
        return _hex_statuses(_from_event_object(r["Event"]))
    if isinstance(r.get("System"), dict) and "EventID" in r["System"]:
        return _hex_statuses(_from_event_object(r))
    if isinstance(r.get("winlog"), dict) or "winlog.event_id" in r:
        return _hex_statuses(_from_winlog(r))
    return _hex_statuses(_from_flat(r))


def is_windows_csv_header(header: list[str]) -> bool:
    names = {norm_key(h) for h in header}
    return bool(names & _EVENT_ID_KEYS) and bool(names & {"computer", "channel", "timegenerated", "timecreated",
                                                           "eventsourcename", "providername", "logname", "machinename"})


def _csv_records(content: str) -> list[dict[str, Any]]:
    text = content.lstrip("﻿")
    first = next((line for line in text.splitlines() if line.strip()), "")
    delimiter = max(",;\t|", key=first.count)
    if not first.count(delimiter):
        return []
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    header = next(reader, [])
    if is_eventviewer_header(header):
        # Event Viewer's "Save All Events As... CSV": the message, rendered, in an unnamed sixth column
        return [rec for row in reader if any(cell.strip() for cell in row) and (rec := eventviewer_record(row))]
    if not is_windows_csv_header(header):
        return []
    return [dict(zip(header, row)) for row in reader if any(cell.strip() for cell in row)]


def records(content: str) -> list[WinRecord]:
    head = content.lstrip("﻿ \t\r\n")[:1]
    raw = json_input.records(content, _ENVELOPES) if head in ("{", "[") else _csv_records(content)
    return [w for r in raw if (w := win_record(r))]


def _share(content: str) -> tuple[float, float]:
    """(share of the first 50 records that are Windows events, share of those that are Sysmon's)."""
    head = content.lstrip("﻿ \t\r\n")[:1]
    raw = json_input.sample(content, _ENVELOPES, n=50) if head in ("{", "[") else _csv_records(content[:200_000])[:50]
    if not raw:
        return 0.0, 0.0
    wins = [w for r in raw if (w := win_record(r))]
    if not wins:
        return 0.0, 0.0
    return len(wins) / len(raw), sum(1 for w in wins if w.sysmon) / len(wins)


def to_log_events(wins: list[WinRecord]) -> list[LogEvent]:
    out: list[LogEvent] = []
    for w in wins:
        ev = (sysmon_event_from_fields(w.event_id, w.time, w.data) if w.sysmon
              else event_from_fields(w.event_id, w.time, w.computer or None, w.data))
        if ev:
            out.append(ev)
    return out


def claim(content: str) -> str | None:
    """"evtx" or "sysmon" when most of the first records are Windows events (Sysmon's, for
    "sysmon"), else None. EvtxParser and SysmonParser ask this beside their XML checks, so each
    format keeps one parser in the registry, placed before ECS (which would claim Winlogbeat's
    records) and the generic readers."""
    windows, sysmon = _share(content)
    if windows < 0.5:
        return None
    return "sysmon" if sysmon >= 0.5 else "evtx"


def parse(content: str) -> list[LogEvent]:
    return to_log_events(records(content))
