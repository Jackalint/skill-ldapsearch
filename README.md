<div align="center">

# `ldapsearch`

### Ldapsearch

_LDAP/Active Directory enumeration: rootDSE discovery, anonymous bind, users/groups/computers, kerberoastable accounts, paged AD queries_

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Discovery&color=457b9d&style=for-the-badge)](https://attack.mitre.org/tactics/TA0007/) ![approval](https://img.shields.io/static/v1?label=approval&message=not+required&color=success&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=never&color=success&style=for-the-badge)

</div>

---

## Overview

Wraps OpenLDAP `ldapsearch` for offensive recon against LDAP / Active Directory. Common uses: rootDSE / namingContexts enumeration, anonymous-bind discovery, full user/group/computer dumps with paged results (defeats AD's silent 1000-entry truncation), kerberoastable / AS-REP-roastable account hunting, and SASL/GSSAPI binds when a Kerberos ticket is available.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Discovery](https://attack.mitre.org/tactics/TA0007/) (`TA0007`) |
| **Requires Approval** | No |
| **Requires Root** | Never |
| **Install Timeout** | `180s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
sudo apt install -y ldap-utils
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
command -v ldapsearch >/dev/null 2>&1 && ldapsearch -VV 2>&1 | grep -qi ldapsearch
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo apt-get remove -y ldap-utils
```

</details>

> [!NOTE]
> Installing ldap-utils (OpenLDAP client tools)...

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
