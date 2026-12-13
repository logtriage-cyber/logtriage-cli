# Synced from the LogTriage service (https://logtriage.app). Edits made here are
# overwritten on the next sync; see 'Contributing' in README.md.
"""
Windows events as Event Viewer renders them: the "Save All Events As… → CSV" export and its message text.

Event Viewer's CSV has five named columns, "Keywords" (Security log) or "Level" (other logs), "Date and
Time" (the viewer's local time), "Source", "Event ID", "Task Category", and an unnamed sixth column with the
rendered message: the event's message template with its fields filled in, as label/value lines grouped
under section headings ("Account For Which Logon Failed:", "Network Information:"...). The labels and
sections are Windows' message templates for the Security events (Microsoft's event pages show each one).

`rendered_fields` turns that text back into the event's XML field names, so the per-event code of the XML
readers runs on it. The free analyzer has the same rules (marketing/src/lib/analyzer/winrendered.mjs);
backend/tests/windows_json/eventviewer_security.csv holds both to the same answers.
"""
from __future__ import annotations

import re

# Sections whose Security ID / Account Name / Account Domain / Logon ID are the event's target account.
TARGET_SECTIONS = ("new logon", "account for which logon failed", "account that was locked out", "target account",
                   "new account", "account information", "target subject", "account whose credentials were used",
                   )
SUBJECT_SECTIONS = ("subject", "creator subject")
ACCOUNT_LABELS = {"security id": "Sid", "account name": "UserName", "account domain": "DomainName",
                  "logon id": "LogonId", "supplied realm name": "DomainName", "user id": "Sid"}
# Labels that name the same XML field wherever they appear (Windows' message templates).
LABELS = {
    "logon type": "LogonType",
    "workstation name": "WorkstationName",
    "source workstation": "Workstation",
    "source network address": "IpAddress",
    "client address": "IpAddress",
    "network address": "IpAddress",
    "source port": "IpPort",
    "client port": "IpPort",
    "port": "IpPort",
    "logon process": "LogonProcessName",
    "authentication package": "AuthenticationPackageName",
    "package name (ntlm only)": "LmPackageName",
    "status": "Status",
    "sub status": "SubStatus",
    "failure code": "Status",
    "result code": "Status",
    "error code": "Status",
    "failure reason": "FailureReason",
    "caller process id": "ProcessId",
    "caller process name": "ProcessName",
    "process id": "ProcessId",
    "process name": "ProcessName",
    "new process id": "NewProcessId",
    "new process name": "NewProcessName",
    "creator process id": "ProcessId",
    "creator process name": "ParentProcessName",
    "process command line": "CommandLine",
    "token elevation type": "TokenElevationType",
    "mandatory label": "MandatoryLabel",
    "service name": "ServiceName",
    "service id": "ServiceSid",
    "ticket options": "TicketOptions",
    "ticket encryption type": "TicketEncryptionType",
    "pre-authentication type": "PreAuthType",
    "authentication package (ntlm)": "PackageName",
    "logon account": "TargetUserName",
    "caller computer name": "TargetDomainName",
    "privileges": "PrivilegeList",
    "target server name": "TargetServerName",
    "service file name": "ImageFile",
    "service type": "ServiceType",
    "service start type": "StartType",
    "service account": "AccountName",
}
EVENTVIEWER_COLUMNS = ("datetime", "source", "eventid", "taskcategory")

_LINE = re.compile(r"^\s*([^:\t]+?):[\t ]*(.*?)\s*$")


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def is_eventviewer_header(header: list[str]) -> bool:
    """Event Viewer's own CSV export: Keywords|Level, Date and Time, Source, Event ID, Task Category."""
    names = [_norm(h) for h in header[:5]]
    return len(names) >= 5 and names[0] in ("keywords", "level") and tuple(names[1:5]) == (
        "dateandtime", "source", "eventid", "taskcategory")


def rendered_fields(message: str) -> dict[str, str]:
    """XML field names and values from a rendered Security event message."""
    out: dict[str, str] = {}
    section = ""
    for raw in (message or "").splitlines():
        if not raw.strip():
            continue
        m = _LINE.match(raw)
        if not m:
            continue
        label, value = m.group(1).strip().lower(), m.group(2).strip()
        indented = raw[:1] in ("\t", " ")
        if not value and not indented:  # a section heading, "Network Information:"
            section = label
            continue
        if not value and indented:      # an empty field
            continue
        if label in ACCOUNT_LABELS and section:
            prefix = ("Target" if any(section.startswith(s) for s in TARGET_SECTIONS)
                      else "Subject" if any(section.startswith(s) for s in SUBJECT_SECTIONS) else "")
            if prefix:
                out.setdefault(prefix + ACCOUNT_LABELS[label], value)
            continue
        name = LABELS.get(label)
        if name == "IpAddress" and value.lower().startswith("::ffff:"):
            value = value[7:]
        if name:
            out.setdefault(name, value)
    return out


def eventviewer_record(row: list[str]) -> dict[str, str] | None:
    """One CSV row of an Event Viewer export as a flat record the Windows readers understand."""
    if len(row) < 5:
        return None
    rec = {"Keywords": row[0], "TimeCreated": row[1], "ProviderName": row[2], "EventID": row[3],
           "Task": row[4]}
    if len(row) > 5:
        rec.update(rendered_fields(row[5]))
    return rec
