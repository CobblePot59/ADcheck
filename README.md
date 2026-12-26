# ADcheck

**Find the Active Directory weaknesses an attacker would exploit, before they do.**

ADcheck audits an Active Directory domain from a single Linux or Windows host and tells you, in plain terms, what is exploitable, how it would be abused, and how to fix it. Over 80 checks, CVSS-scored findings, and a report you can hand straight to the infrastructure team.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)](https://www.python.org)
[![License](https://img.shields.io/badge/License-GPL%20v3.0-blue.svg?style=flat-square)](LICENSE)

![ADcheck Demo](.github/pictures/ADcheck.gif)

---

## Highlights

- **80+ checks** covering accounts, GPOs and hardening, domain infrastructure, ACLs and delegations.
- **Prioritized results**: each failed check carries a CVSS score, exploitation hints (`-e`) and remediation advice (`-f`).
- **Reports ready to share**: HTML or Markdown output (`-o html|md`), or a condensed summary (`--summarize`).
- **Flexible authentication**: password, NT hash, AES key or Kerberos, over LDAP, LDAPS or ADWS (`--protocol adws`).
- **Cross-platform and open source**: pure Python, runs from your pentest box, GPLv3.

---

## Why ADcheck?

Every Active Directory accumulates security debt over the years: forgotten test accounts, service accounts nobody reviews, overly broad delegations, inconsistent password policies, privileged group memberships that never get cleaned up. Team turnover and limited visibility make it worse.

The domain looks fine on paper, yet it hides the exact weaknesses attackers rely on for **lateral movement, persistence and privilege escalation**.

ADcheck doesn't measure how "mature" a domain is. It **analyzes its attack surface** and answers the questions that matter during an assessment:

- What administrative flaws are present?
- Which delegations can be abused?
- Which accounts pose a real compromise risk?
- Which settings open the way to lateral movement?

Findings come already interpreted, with the reason they matter and how to fix them, so you can act on them right away instead of digging through raw data.

ADcheck complements rather than replaces existing tools: compliance scanners give you a maturity score, graph tools like BloodHound map attack paths, and ADcheck quickly surfaces the exploitable misconfigurations in between.

---

## Quick Start

```bash
# Install UV
pip install uv --break-system-packages
uv tool update-shell && source ~/.zshrc

# Install ADcheck
uv tool install git+https://github.com/CobblePot59/ADcheck.git

# Run an assessment
adcheck -d 'example.com' -u 'Administrator' -p 'Password1' --dc-ip '192.168.1.1'

# Full HTML report with exploitation hints and fixes
adcheck -d 'example.com' -u 'Administrator' -p 'Password1' --dc-ip '192.168.1.1' -e -f -o html
```

### From source

```bash
git clone https://github.com/CobblePot59/ADcheck.git
cd ADcheck
uv sync
uv run adcheck -d 'example.com' -u 'Administrator' -p 'Password1' --dc-ip '192.168.1.1'
```

---

## Readable Output

Results are color-coded so you can triage at a glance:

- **Red**: vulnerability or dangerous misconfiguration to fix first
- **Green**: secure or compliant setting
- **White**: informational data

[View a sample HTML report](https://html-preview.github.io/?url=https://raw.githubusercontent.com/CobblePot59/ADcheck/main/.github/report.html)

---

## Security Checks

### User Account Management

Detect account-level vulnerabilities and misconfigurations:
<details>
  <summary>Click to expand/collapse</summary>

- [x] Admin accounts that can be delegated
- [x] Admin accounts not in "_Protected Users_" group
- [x] Accounts which can use DES authentication
- [x] Accounts vulnerable to ASRepRoasting attack
- [x] Accounts with `altSecurityIdentities` attributes
- [x] Accounts with `userPassword` attributes
- [x] Accounts with `unixUserPassword` attributes
- [x] Accounts with `unicodePwd` attributes
- [x] Accounts with `msDS-HostServiceAccount` attribute
- [x] Accounts with blank password
- [x] Accounts vulnerable to KerbeRoasting attack
- [x] Locked accounts
- [x] Number of accounts which have never expiring passwords
- [x] Number of accounts with identical passwords
- [x] Number of inactive accounts
- [x] Number of accounts in "_Schema Admins_" group
- [x] Accounts which have reversible passwords
- [x] Accounts vulnerable to timeroasting attack
- [x] Accounts that had admin rights in the past
- [x] Accounts with password not required
- [x] Name of Pre-Windows 2000 Compatible Access group members
- [x] Get List of users in Privesc group
- [x] Get Users with description
- [x] Verify if The native administrator account has been used recently
- [x] Get Group Managed Service Accounts

</details>

### Audit & Policy Management

Verify security policy compliance and endpoint hardening:
<details>
  <summary>Click to expand/collapse</summary>

- [x] Get Audit Policy
- [x] Get Default password policy
- [x] Get Group Policy Object by Organizational Unit
- [x] Name of Group Policy containing a password
- [x] Verify if Force logoff when logon hours expire
- [x] Verify if MSI packages are always installed with elevated privileges
- [x] Verify if CredentialGuard is enabled
- [x] Verify if LM hash storage disabled
- [x] Verify if Authentication limited to NTLMv2 mechanism only
- [x] Verify if AppLocker rules defined
- [x] Verify if gpp_autologon is enabled
- [x] Verify if Bitlocker is enabled
- [x] Verify if Firewall is disabled
- [x] Verify if IPv4 preferred over IPv6
- [x] Verify if LLMNR, NetBIOS or mDNS is enabled
- [x] Verify if Too many logons are kept in the LSA cache
- [x] Verify if Lsass runs as a protected process
- [x] Verify if Powershell v2 is enabled
- [x] Verify if Powershell events are logged
- [x] Verify if Powershell is configured in Restricted mode
- [x] Verify if RDP use NLA
- [x] Verify if RDP is secured over pass the hash attack
- [x] Verify if RDP session timeout is too short
- [x] Verify if UAC configuration is secure
- [x] Verify if WDigest authentication enabled
- [x] Verify if WPAD is disabled
- [x] Verify if Windows Script Host is disabled
- [x] Verify if WSUS server is not used
- [x] Get Name of AMSI installed
- [x] Trusted Root Certification Authorities status

</details>

### Infrastructure & Domain

Assess domain-wide architecture and security posture:
<details>
  <summary>Click to expand/collapse</summary>

- [x] Computers with bitlocker keys
- [x] Get Domain Controllers
- [x] Get Functional level of domain
- [x] Get Kerberos config
- [x] Verify if Non-admin users can add up to 10 computer(s) to a domain
- [x] Get Supported Kerberos encryption algorithms
- [x] Verify if Kerberos password last changed < 40 days
- [x] Verify if LAPS is installed
- [x] Get Password Settings Object
- [x] Verify if Recycle Bin is enabled
- [x] Verify if The computer was recently backed up
- [x] Verify if The computer is up to date
- [x] Get Supported encryption by Domain Controllers
- [x] Verify if SMB signing is required
- [x] Verify if Spooler service is enabled on remote target
- [x] Verify if LDAP signature was required on target
- [x] Verify if Channel binding is enforced
- [x] Ldap anonymous bind
- [x] DFSR SYSVOL
- [x] Get Trust Relationships
- [x] Get List of Named pipes

</details>

### Privileges & Delegations

Uncover privilege abuse vectors and delegation chains:
<details>
  <summary>Click to expand/collapse</summary>
  
- [x] Registry access rights
- [x] Get Control delegations by container
- [x] Get Privilege Rights (SeDebugPrivilege, SeBackupPrivilege, ...)
- [x] Get Authentication policy silos
- [x] Name of Trust accounts for the delegation
- [x] Name of Computers with rbac
- [x] Verify if User can create dns record
- [x] Verify if DNS zone transfer (AXFR) is allowed
- [x] Computers with constrained delegation
- [x] Get Group policy folder/file rights
- [x] WinRM authorization
- [x] Share accessible in read/write by everyone

</details>

---

## Roadmap

- [x] ADWS collection backend
- [x] Human readable summary of ACLs
- [ ] Azure (Entra ID)
- [ ] Persistent attack traces (mimikatz, certipy, tickets, DSRM, ACLs)

---

## Responsible Use

ADcheck is intended for authorized assessments only. Before running it:

- Make sure you are **authorized** to audit the target Active Directory
- **Notify the security and infrastructure teams**
- Use a dedicated testing machine when possible

To get the most out of it, archive reports to track progress over time, share findings with the teams in charge of remediation, and use the results to replay realistic attack scenarios.
