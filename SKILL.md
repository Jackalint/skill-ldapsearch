---
name: ldapsearch
description: "LDAP/Active Directory enumeration: rootDSE discovery, anonymous bind, users/groups/computers, kerberoastable accounts, paged AD queries"
requires: {}
requires_approval: false
requires_root: never
category: to-do
---

Wraps OpenLDAP `ldapsearch` for offensive recon against LDAP / Active Directory. Common uses: rootDSE / namingContexts enumeration, anonymous-bind discovery, full user/group/computer dumps with paged results (defeats AD's silent 1000-entry truncation), kerberoastable / AS-REP-roastable account hunting, and SASL/GSSAPI binds when a Kerberos ticket is available.

## Parameters
- `target` (required, string) — LDAP server IP or hostname
- `base` (optional, string) — search base DN (e.g. "DC=domain,DC=local"); omit for rootDSE / auto
- `filter` (optional, string) — LDAP filter, default "(objectClass=*)"
- `bind_dn` (optional, string) — bind DN for simple bind (e.g. "CN=Administrator,CN=Users,DC=domain,DC=local")
- `password` (optional, string) — bind password (written to a temp file and passed via -y to avoid /proc leakage)
- `scope` (optional, string) — search scope: "base", "one", "sub" (default), or "children"
- `attributes` (optional, string) — comma-separated attributes to return (omit for all)
- `port` (optional, integer) — LDAP port, default 389 (or 636 for LDAPS)
- `use_ssl` (optional, boolean) — use LDAPS (ldaps://) instead of plain ldap://
- `start_tls` (optional, boolean) — issue StartTLS on the plain connection (-ZZ, mandatory)
- `paged_size` (optional, integer) — request paged results (-E pr=N/noprompt); essential for AD where MaxPageSize=1000 silently truncates
- `sizelimit` (optional, integer) — server-side size limit (-z)
- `timelimit` (optional, integer) — server-side time limit (-l), in seconds
- `ldif_format` (optional, string) — LDIF output mode: "L" (no comments), "LL" (no version), "LLL" (no comments, no version)
- `sasl_mech` (optional, string) — SASL mechanism (e.g. "GSSAPI" for Kerberos); when set, simple-bind (-x) is suppressed
- `sasl_authid` (optional, string) — SASL authentication identity (-U)
- `protocol_version` (optional, integer) — LDAP protocol version, 2 or 3 (-P)
- `rootdse` (optional, boolean) — convenience: run the canonical anonymous rootDSE query (base="", scope=base, filter="(objectClass=*)", returning namingContexts/defaultNamingContext/supportedSASLMechanisms/supportedLDAPVersion/currentTime). Overrides base/scope/filter/attributes.
- `preset` (optional, string) — canned AD recon filter; one of: "users", "computers", "groups", "gpos", "kerberoastable", "asreproastable", "domain_admins", "trusted_for_delegation". Sets `filter` when not explicitly provided.
- `timeout` (optional, integer) — wrapper-side subprocess timeout in seconds, default 120
- `extra_args` (optional, string) — raw extra arguments appended verbatim (shlex-split) for flags not modeled above

## Returns
LDIF-formatted search results (DN + requested attributes). On truncation, output is cut at a record boundary and a marker is appended. Errors are prefixed "Error:".

## Notes
- Authentication semantics: simple bind (`-x`) is added by default unless `sasl_mech` is set. When `password` is supplied without `bind_dn` it is ignored (no-op). The password is written to a 0600 tempfile and passed via `-y` so it does not appear in `/proc/*/cmdline`.
- For unknown AD targets, start with `rootdse=true` to discover `namingContexts` / `defaultNamingContext`, then re-query with `base=<naming context>` and `paged_size=1000`.
- `preset` is a shortcut — explicit `filter` always wins.
- StartTLS (`start_tls=true`) is incompatible with `use_ssl=true`; LDAPS already wraps the connection.

## Examples
- rootDSE: `{"target":"10.0.0.5","rootdse":true}`
- All users with paging: `{"target":"dc01.lab.local","base":"DC=lab,DC=local","preset":"users","paged_size":1000}`
- Kerberoastable accounts: `{"target":"dc01","base":"DC=lab,DC=local","preset":"kerberoastable","attributes":"sAMAccountName,servicePrincipalName"}`
- Authenticated dump over StartTLS: `{"target":"dc01","bind_dn":"CN=svc,DC=lab,DC=local","password":"Pw!","base":"DC=lab,DC=local","start_tls":true,"paged_size":1000}`
- GSSAPI/Kerberos bind: `{"target":"dc01","sasl_mech":"GSSAPI","base":"DC=lab,DC=local","filter":"(objectClass=user)"}`
