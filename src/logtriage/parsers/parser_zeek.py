# Synced from the LogTriage service (https://logtriage.app). Edits made here are
# overwritten on the next sync; see 'Contributing' in README.md.
"""
Zeek (formerly Bro) unified log parser.

Zeek writes TSV logs with a metadata header block. The #path line identifies
the log type (http, conn, dns, ssl, files, weird, notice, etc.) and #fields
lists the column names dynamically, so one parser handles all Zeek log types.

Reference: https://docs.zeek.org/en/master/log-formats.html

Header-less logs (2026-12-02): `zeek-cut` with no column names prints every column and, by
default, no header block ("If no columns are given, all are selected. By default, zeek-cut does
not include format header blocks in the output" — tools/zeek-cut/zeek-cut.c), and public Zeek
datasets often ship that way. A user's ftp.log in that shape was read by the generic CSV reader,
which took the FTP password column for the user and FTP reply codes for HTTP statuses. Such a
file is recognised by Zeek's common columns (an epoch time, a connection uid, the 4-tuple) and
its log type by the value shapes of the columns after them, with the field order of Zeek's own
scripts (scripts/base/protocols/*/main.zeek, Bro v2.2, v2.4, v2.5, Zeek v3.0 and master). The
analyzer applies the same rules (marketing/src/lib/analyzer/zeekLayout.mjs); the fixture
backend/tests/zeek_headerless/cases.json holds both to them.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Callable

from logtriage.parsers.base_parser import BaseParser
from logtriage.models import LogEvent, LogFormat

logger = logging.getLogger(__name__)

_EMPTY = {"-", "(empty)", ""}

# Zeek conn_state codes → approximate HTTP status
_CONN_STATE_STATUS: dict[str, int] = {
    "SF":     200,   # Normal established + FIN close
    "S0":     408,   # SYN only, no response
    "REJ":    403,   # RST reply to SYN
    "RSTOS0": 400,
    "RSTRH":  400,
    "SH":     408,   # Half-open (SYN + SYN-ACK, no final ACK)
    "SHR":    408,
    "RSTO":   400,   # RST by originator
    "RSTR":   400,   # RST by responder
    "OTH":    200,
}


# ── Header-less logs (zeek-cut output) ───────────────────────────────────────

_COMMON = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
_TS_RE = re.compile(r"^\d{9,10}(?:\.\d{1,9})?$")
_UID_RE = re.compile(r"^C?[0-9A-Za-z]{10,20}$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$")
_INT_RE = re.compile(r"^\d+$")
_NUM_RE = re.compile(r"^\d+(?:\.\d+)?$")
_CODE_RE = re.compile(r"^[1-5]\d\d$")
_VERSION_RE = re.compile(r"^\d(?:\.\d)?$")
_METHOD_RE = re.compile(r"^[A-Z][A-Z_-]{1,19}$")
_FTP_COMMAND_RE = re.compile(r"^[A-Z]{3,4}$")
_CONN_STATES = {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
_DIRECTIONS = {"INBOUND", "OUTBOUND"}

Check = Callable[[str], bool]


def _one_of(values: set[str]) -> Check:
    return lambda v: v in values


def _matches(rx: re.Pattern[str]) -> Check:
    return lambda v: bool(rx.match(v))


_IP: Check = lambda v: bool(_IPV4_RE.match(v) or _IPV6_RE.match(v))  # noqa: E731
_PORT: Check = lambda v: bool(_INT_RE.match(v)) and int(v) <= 65535  # noqa: E731

# Field names after the common six, per log type and Zeek version, from Zeek's scripts.
# (type, names, value checks by column index, columns that must hold a value in most rows, widths or None)
_LAYOUTS: list[tuple[str, list[str], dict[int, Check], set[int], set[int] | None]] = [
    # conn.log, Bro 2.2 (no local_resp) — only this width; the first columns are the same in every version
    ("conn", ["proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig", "missed_bytes",
              "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents"],
     {6: _one_of({"tcp", "udp", "icmp", "unknown_transport"}), 8: _matches(_NUM_RE), 9: _matches(_INT_RE),
      10: _matches(_INT_RE), 11: _one_of(_CONN_STATES)}, {6, 11}, {20}),
    # conn.log, Bro 2.4 to Zeek master (ip_proto since Zeek 7)
    ("conn", ["proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp",
              "missed_bytes", "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
              "ip_proto"],
     {6: _one_of({"tcp", "udp", "icmp", "unknown_transport"}), 8: _matches(_NUM_RE), 9: _matches(_INT_RE),
      10: _matches(_INT_RE), 11: _one_of(_CONN_STATES)}, {6, 11}, None),
    # dns.log, Bro 2.5 to master (rtt; opcode since Zeek 7)
    ("dns", ["proto", "trans_id", "rtt", "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
             "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected", "opcode", "opcode_name"],
     {6: _one_of({"udp", "tcp"}), 7: _matches(_INT_RE), 8: _matches(_NUM_RE), 10: _matches(_INT_RE),
      12: _matches(_INT_RE), 14: _matches(_INT_RE)}, {6}, None),
    # dns.log, Bro 2.2 and 2.4 (no rtt)
    ("dns", ["proto", "trans_id", "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
             "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected"],
     {6: _one_of({"udp", "tcp"}), 7: _matches(_INT_RE), 9: _matches(_INT_RE), 11: _matches(_INT_RE),
      13: _matches(_INT_RE)}, {6}, None),
    # http.log, Zeek 3.0 to master (origin)
    ("http", ["trans_depth", "method", "host", "uri", "referrer", "version", "user_agent", "origin", "request_body_len",
              "response_body_len", "status_code", "status_msg", "info_code", "info_msg", "tags", "username", "password",
              "proxied"],
     {6: _matches(_INT_RE), 7: _matches(_METHOD_RE), 11: _matches(_VERSION_RE), 14: _matches(_INT_RE),
      15: _matches(_INT_RE), 16: _matches(_CODE_RE)}, {7}, None),
    # http.log, Bro 2.5 (version, no origin)
    ("http", ["trans_depth", "method", "host", "uri", "referrer", "version", "user_agent", "request_body_len",
              "response_body_len", "status_code", "status_msg", "info_code", "info_msg", "tags", "username", "password",
              "proxied"],
     {6: _matches(_INT_RE), 7: _matches(_METHOD_RE), 11: _matches(_VERSION_RE), 13: _matches(_INT_RE),
      14: _matches(_INT_RE), 15: _matches(_CODE_RE)}, {7}, None),
    # http.log, Bro 2.2 and 2.4 (no version)
    ("http", ["trans_depth", "method", "host", "uri", "referrer", "user_agent", "request_body_len", "response_body_len",
              "status_code", "status_msg", "info_code", "info_msg", "filename", "tags", "username", "password",
              "proxied"],
     {6: _matches(_INT_RE), 7: _matches(_METHOD_RE), 12: _matches(_INT_RE), 13: _matches(_INT_RE),
      14: _matches(_CODE_RE)}, {7}, None),
    # ftp.log, Bro 2.2 to master (data_channel is a record of four logged fields; fuid from files.zeek)
    ("ftp", ["user", "password", "command", "arg", "mime_type", "file_size", "reply_code", "reply_msg",
             "data_channel.passive", "data_channel.orig_h", "data_channel.resp_h", "data_channel.resp_p", "fuid"],
     {8: _matches(_FTP_COMMAND_RE), 11: _matches(_INT_RE), 12: _matches(_CODE_RE), 14: _one_of({"T", "F"})},
     {8}, None),
    # ssh.log, Bro 2.5 to master (auth_attempts)
    ("ssh", ["version", "auth_success", "auth_attempts", "direction", "client", "server"],
     {6: _one_of({"1", "2"}), 7: _one_of({"T", "F"}), 8: _matches(_INT_RE), 9: _one_of(_DIRECTIONS)}, {6}, None),
    # ssh.log, Bro 2.4
    ("ssh", ["version", "auth_success", "direction", "client", "server"],
     {6: _one_of({"1", "2"}), 7: _one_of({"T", "F"}), 8: _one_of(_DIRECTIONS)}, {6}, None),
    # ssh.log, Bro 2.2
    ("ssh", ["status", "direction", "client", "server"],
     {6: _one_of({"success", "failure", "undetermined"}), 7: _one_of(_DIRECTIONS)}, {6}, None),
]


_SAMPLE_BYTES = 262144


def _rows(text: str, limit: int = 50) -> list[list[str]]:
    # A cut at the sample limit would leave a partial last line: stop at the last whole one.
    chunk = text[: max(0, text.rfind("\n", 0, _SAMPLE_BYTES))] if len(text) > _SAMPLE_BYTES else text
    out: list[list[str]] = []
    for line in chunk.split("\n"):
        if not line.strip() or line.startswith("#"):
            continue
        out.append(line.rstrip("\r").split("\t"))
        if len(out) >= limit:
            break
    return out


def _common_row(row: list[str]) -> bool:
    return (len(row) >= 6 and bool(_TS_RE.match(row[0])) and bool(_UID_RE.match(row[1]))
            and _IP(row[2]) and _PORT(row[3]) and _IP(row[4]) and _PORT(row[5]))


def _fits(rows: list[list[str]], checks: dict[int, Check], required: set[int], widths: set[int] | None) -> bool:
    need = 0.9 * len(rows)
    if widths is not None and sum(1 for r in rows if len(r) in widths) < need:
        return False
    for i, check in checks.items():
        ok = sum(1 for r in rows if i < len(r) and (r[i] in _EMPTY or check(r[i])))
        if ok < need:
            return False
    for i in required:
        if sum(1 for r in rows if i < len(r) and r[i] not in _EMPTY) < 0.5 * len(rows):
            return False
    return True


def headerless_layout(text: str) -> tuple[str, list[str]] | None:
    """(log type, field names) for a Zeek log without its header block, or None when the text is
    not one. The type is "" when the common columns fit but no known log type does; then only
    the common six are named."""
    rows = _rows(text)
    if len(rows) < 1 or sum(1 for r in rows if _common_row(r)) < 0.9 * len(rows):
        return None
    width = max(len(r) for r in rows)
    for kind, names, checks, required, widths in _LAYOUTS:
        if _fits(rows, checks, required, widths):
            fields = (_COMMON + names)[:width]
            return kind, fields + [f"col{i + 1}" for i in range(len(fields), width)]
    return "", _COMMON + [f"col{i + 1}" for i in range(6, width)]


# FTP reply codes (RFC 959 §4.2): 1yz-3yz go on, 530/532 are "not logged in", other 4yz/5yz refuse.
def _ftp_status(reply: int | None) -> int | None:
    if reply is None:
        return None
    if reply < 400:
        return 200
    return 401 if reply in (530, 532) else 400


def _safe_int(val: str | None) -> int | None:
    if val is None or val in _EMPTY:
        return None
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return None


def _parse_ts(raw: str | None) -> datetime:
    if not raw or raw in _EMPTY:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    except (ValueError, OSError):
        return datetime.now(timezone.utc)


def _field(f: dict[str, str | None], *keys: str) -> str | None:
    for k in keys:
        v = f.get(k)
        if v is not None:
            return v
    return None


def _row_to_log(path: str, fields: list[str], values: list[str]) -> LogEvent | None:
    try:
        # Build dict; replace Zeek empty/unset markers with None
        f: dict[str, str | None] = {
            k: (None if v in _EMPTY else v)
            for k, v in zip(fields, values)
        }

        ts = _parse_ts(f.get("ts"))
        src_ip = _field(f, "id.orig_h", "orig_h")

        if path == "http":
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f.get("uri"),
                resource_display_name=f.get("host"),
                http_method=f.get("method"),
                status_code=_safe_int(f.get("status_code")),
                user_agent=f.get("user_agent"),
                response_size_bytes=_safe_int(f.get("response_body_len")),
                referrer=f.get("referrer"),
            )

        if path == "conn":
            resp_h = f.get("id.resp_h")
            resp_p = f.get("id.resp_p")
            conn_state = f.get("conn_state") or ""
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f"{resp_h}:{resp_p}" if resp_h and resp_p else resp_h,
                http_method=(f.get("proto") or "").upper() or None,
                status_code=_CONN_STATE_STATUS.get(conn_state, 200),
                response_size_bytes=_safe_int(f.get("resp_bytes")),
            )

        if path == "dns":
            rcode = f.get("rcode_name", "NOERROR")
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f.get("query"),
                http_method="DNS",
                resource_display_name=f.get("qtype_name"),
                status_code=200 if rcode == "NOERROR" else 400,
            )

        if path == "ssl":
            established = f.get("established", "F")
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f.get("server_name"),
                resource_display_name=f.get("subject"),
                http_method="TLS",
                status_code=200 if established == "T" else 400,
            )

        if path == "files":
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f.get("filename") or f.get("sha256") or f.get("md5"),
                http_method="FILE",
                status_code=200,
                file_hash=f.get("sha256") or f.get("md5"),
            )

        if path == "ftp":
            # The password column is never read: Zeek logs it for anonymous logins (an e-mail address
            # by convention), and a user is the `user` column alone.
            user = f.get("user")
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                user_principal_name=None if user in (None, "<unknown>") else user,
                path=f.get("arg"),
                http_method=f.get("command") or "FTP",
                status_code=_ftp_status(_safe_int(f.get("reply_code"))),
                response_size_bytes=_safe_int(f.get("file_size")),
            )

        if path == "ssh":
            success = f.get("auth_success") or {"success": "T", "failure": "F"}.get(f.get("status") or "")
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f"{f.get('id.resp_h')}:{f.get('id.resp_p')}",
                http_method="SSH",
                status_code=200 if success == "T" else 401 if success == "F" else None,
                user_agent=f.get("client"),
            )

        if path in ("weird", "notice", "signature"):
            return LogEvent(
                source_format=LogFormat.ZEEK,
                timestamp=ts,
                ip_address=src_ip,
                path=f.get("name") or f.get("msg") or path,
                http_method=path.upper(),
                status_code=400,
            )

        # Generic fallback for other log types
        return LogEvent(
            source_format=LogFormat.ZEEK,
            timestamp=ts,
            ip_address=src_ip,
            path=path,
            http_method=path.upper(),
            status_code=200,
        )

    except Exception as exc:
        logger.debug("Zeek: skipping row in %s log: %s", path, exc)
        return None


def parse_zeek(raw_text: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    fields: list[str] = []
    separator = "\t"
    path = "unknown"
    if not any(line.startswith("#fields") for line in raw_text[:262144].splitlines()[:50]):
        layout = headerless_layout(raw_text)
        if layout:
            path, fields = layout[0] or "unknown", layout[1]

    for line in raw_text.splitlines():
        line_stripped = line.strip()
        if not line_stripped:
            continue

        if line_stripped.startswith("#"):
            # Metadata header lines
            if line_stripped.startswith("#separator"):
                # "#separator \x09" or "#separator \\t"
                sep_raw = line_stripped.split(" ", 1)[1] if " " in line_stripped else "\t"
                separator = sep_raw.encode("utf-8").decode("unicode_escape")
            elif line_stripped.startswith("#fields"):
                fields = line_stripped.split(separator)[1:]  # skip the "#fields" token
            elif line_stripped.startswith("#path"):
                path = line_stripped.split(separator)[1] if separator in line_stripped else line_stripped.split()[1]
            # ignore #types, #open, #close, #set_separator, etc.
            continue

        if not fields:
            continue

        values = line.split(separator)
        if e := _row_to_log(path, fields, values):
            events.append(e)

    logger.info("Zeek parser: %d events (path=%s)", len(events), path)
    return events


class ZeekParser(BaseParser):
    """Plugin-registry entry for Zeek (Bro) unified TSV logs."""

    format_name = "zeek"

    @classmethod
    def can_parse(cls, content: str, filename: str) -> bool:
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            # Zeek logs start with the #separator directive, unless zeek-cut dropped the header block
            return stripped.startswith("#separator") or headerless_layout(content) is not None
        return False

    @classmethod
    def parse(cls, content: str, filename: str = "") -> list[LogEvent]:
        return parse_zeek(content)
