# Synced from the LogTriage service (https://logtriage.app). Edits made here are
# overwritten on the next sync; see 'Contributing' in README.md.
"""
Microsoft's EventData field names in template order, per event ID — what a JSON export of
Windows events is mapped onto (parser_windows_json.py).

Copied from the site's checked facts so the CLI, which ships backend/ingestion only, has them:
- SECURITY_FIELDS: marketing/src/data/reference/windows-event-ids-official.json ("xmlFields",
  scraped from Microsoft's event pages by marketing/scripts/refresh_official_codes.py);
- SYSMON_FIELDS: marketing/src/data/reference/sysmon-events-official.json ("fields", from
  Sysmon's manifest, github.com/microsoft/SysmonCommon).
backend/tests/test_windows_json.py fails when either drifts from its source.
"""
from __future__ import annotations

SECURITY_FIELDS: dict[int, tuple[str, ...]] = {
    1102: (),
    4624: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'TargetLogonId', 'LogonType', 'LogonProcessName', 'AuthenticationPackageName', 'WorkstationName', 'LogonGuid', 'TransmittedServices', 'LmPackageName', 'KeyLength', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort', 'ImpersonationLevel', 'RestrictedAdminMode', 'TargetOutboundUserName', 'TargetOutboundDomainName', 'VirtualAccount', 'TargetLinkedLogonId', 'ElevatedToken'),
    4625: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'Status', 'FailureReason', 'SubStatus', 'LogonType', 'LogonProcessName', 'AuthenticationPackageName', 'WorkstationName', 'TransmittedServices', 'LmPackageName', 'KeyLength', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort'),
    4634: ('TargetUserSid', 'TargetUserName', 'TargetDomainName', 'TargetLogonId', 'LogonType'),
    4647: ('TargetUserSid', 'TargetUserName', 'TargetDomainName', 'TargetLogonId'),
    4648: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'LogonGuid', 'TargetUserName', 'TargetDomainName', 'TargetLogonGuid', 'TargetServerName', 'TargetInfo', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort'),
    4672: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'),
    4688: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'NewProcessId', 'NewProcessName', 'TokenElevationType', 'ProcessId', 'CommandLine', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'TargetLogonId', 'ParentProcessName', 'MandatoryLabel'),
    4697: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'ServiceName', 'ServiceFileName', 'ServiceType', 'ServiceStartType', 'ServiceAccount'),
    4698: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContent', 'ClientProcessStartKey', 'ClientProcessId', 'ParentProcessId', 'RpcCallClientLocality', 'FQDN'),
    4699: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContent', 'ClientProcessStartKey', 'ClientProcessId', 'ParentProcessId', 'RpcCallClientLocality', 'FQDN'),
    4702: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContentNew', 'ClientProcessStartKey', 'ClientProcessId', 'ParentProcessId', 'RpcCallClientLocality', 'FQDN'),
    4719: ('SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'CategoryId', 'SubcategoryId', 'SubcategoryGuid', 'AuditPolicyChanges'),
    4720: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList', 'SamAccountName', 'DisplayName', 'UserPrincipalName', 'HomeDirectory', 'HomePath', 'ScriptPath', 'ProfilePath', 'UserWorkstations', 'PasswordLastSet', 'AccountExpires', 'PrimaryGroupId', 'AllowedToDelegateTo', 'OldUacValue', 'NewUacValue', 'UserAccountControl', 'UserParameters', 'SidHistory', 'LogonHours'),
    4722: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'),
    4723: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'),
    4724: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'),
    4725: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'),
    4726: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'),
    4732: ('MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'),
    4733: ('MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'),
    4738: ('Dummy', 'TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList', 'SamAccountName', 'DisplayName', 'UserPrincipalName', 'HomeDirectory', 'HomePath', 'ScriptPath', 'ProfilePath', 'UserWorkstations', 'PasswordLastSet', 'AccountExpires', 'PrimaryGroupId', 'AllowedToDelegateTo', 'OldUacValue', 'NewUacValue', 'UserAccountControl', 'UserParameters', 'SidHistory', 'LogonHours'),
    4740: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'),
    4767: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'),
    4768: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'ServiceName', 'ServiceSid', 'TicketOptions', 'Status', 'TicketEncryptionType', 'PreAuthType', 'IpAddress', 'IpPort', 'CertIssuerName', 'CertSerialNumber', 'CertThumbprint', 'ResponseTicket', 'AccountSupportedEncryptionTypes', 'AccountAvailableKeys', 'ServiceSupportedEncryptionTypes', 'ServiceAvailableKeys', 'DCSupportedEncryptionTypes', 'DCAvailableKeys', 'ClientAdvertizedEncryptionTypes', 'SessionKeyEncryptionType', 'PreAuthEncryptionType'),
    4769: ('TargetUserName', 'TargetDomainName', 'ServiceName', 'ServiceSid', 'TicketOptions', 'TicketEncryptionType', 'IpAddress', 'IpPort', 'Status', 'LogonGuid', 'TransmittedServices', 'RequestTicketHash', 'ResponseTicketHash', 'AccountSupportedEncryptionTypes', 'AccountAvailableKeys', 'ServiceSupportedEncryptionTypes', 'ServiceAvailableKeys', 'DCSupportedEncryptionTypes', 'DCAvailableKeys', 'ClientAdvertizedEncryptionTypes', 'SessionKeyEncryptionType'),
    4771: ('TargetUserName', 'TargetSid', 'ServiceName', 'TicketOptions', 'Status', 'PreAuthType', 'IpAddress', 'IpPort', 'CertIssuerName', 'CertSerialNumber', 'CertThumbprint'),
    4776: ('PackageName', 'TargetUserName', 'Workstation', 'Status'),
    4778: ('AccountName', 'AccountDomain', 'LogonID', 'SessionName', 'ClientName', 'ClientAddress'),
    4779: ('AccountName', 'AccountDomain', 'LogonID', 'SessionName', 'ClientName', 'ClientAddress'),
    4798: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'CallerProcessId', 'CallerProcessName'),
    4799: ('TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'CallerProcessId', 'CallerProcessName'),
}

SYSMON_FIELDS: dict[int, tuple[str, ...]] = {
    1: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'FileVersion', 'Description', 'Product', 'Company', 'OriginalFileName', 'CommandLine', 'CurrentDirectory', 'User', 'LogonGuid', 'LogonId', 'TerminalSessionId', 'IntegrityLevel', 'Hashes', 'ParentProcessGuid', 'ParentProcessId', 'ParentImage', 'ParentCommandLine', 'ParentUser'),
    2: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetFilename', 'CreationUtcTime', 'PreviousCreationUtcTime', 'User'),
    3: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'User', 'Protocol', 'Initiated', 'SourceIsIpv6', 'SourceIp', 'SourceHostname', 'SourcePort', 'SourcePortName', 'DestinationIsIpv6', 'DestinationIp', 'DestinationHostname', 'DestinationPort', 'DestinationPortName'),
    4: ('UtcTime', 'State', 'Version', 'SchemaVersion'),
    5: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'User'),
    6: ('RuleName', 'UtcTime', 'ImageLoaded', 'Hashes', 'Signed', 'Signature', 'SignatureStatus'),
    7: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'ImageLoaded', 'FileVersion', 'Description', 'Product', 'Company', 'OriginalFileName', 'Hashes', 'Signed', 'Signature', 'SignatureStatus', 'User'),
    8: ('RuleName', 'UtcTime', 'SourceProcessGuid', 'SourceProcessId', 'SourceImage', 'TargetProcessGuid', 'TargetProcessId', 'TargetImage', 'NewThreadId', 'StartAddress', 'StartModule', 'StartFunction', 'SourceUser', 'TargetUser'),
    9: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'Device', 'User'),
    10: ('RuleName', 'UtcTime', 'SourceProcessGUID', 'SourceProcessId', 'SourceThreadId', 'SourceImage', 'TargetProcessGUID', 'TargetProcessId', 'TargetImage', 'GrantedAccess', 'CallTrace', 'SourceUser', 'TargetUser'),
    11: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetFilename', 'CreationUtcTime', 'User'),
    12: ('RuleName', 'EventType', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetObject', 'User'),
    13: ('RuleName', 'EventType', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetObject', 'Details', 'User'),
    14: ('RuleName', 'EventType', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetObject', 'NewName', 'User'),
    15: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'TargetFilename', 'CreationUtcTime', 'Hash', 'Contents', 'User'),
    16: ('UtcTime', 'Configuration', 'ConfigurationFileHash'),
    17: ('RuleName', 'EventType', 'UtcTime', 'ProcessGuid', 'ProcessId', 'PipeName', 'Image', 'User'),
    18: ('RuleName', 'EventType', 'UtcTime', 'ProcessGuid', 'ProcessId', 'PipeName', 'Image', 'User'),
    19: ('RuleName', 'EventType', 'UtcTime', 'Operation', 'User', 'EventNamespace', 'Name', 'Query'),
    20: ('RuleName', 'EventType', 'UtcTime', 'Operation', 'User', 'Name', 'Type', 'Destination'),
    21: ('RuleName', 'EventType', 'UtcTime', 'Operation', 'User', 'Consumer', 'Filter'),
    22: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'QueryName', 'QueryStatus', 'QueryResults', 'Image', 'User'),
    23: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'User', 'Image', 'TargetFilename', 'Hashes', 'IsExecutable', 'Archived'),
    24: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'Session', 'ClientInfo', 'Hashes', 'Archived', 'User'),
    25: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'Image', 'Type', 'User'),
    26: ('RuleName', 'UtcTime', 'ProcessGuid', 'ProcessId', 'User', 'Image', 'TargetFilename', 'Hashes', 'IsExecutable'),
    27: (),
    28: (),
    29: (),
    255: ('UtcTime', 'ID', 'Description'),
}
