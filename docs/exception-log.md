# Risk Acceptance Rule and Exception Log

My audit found two broad firewall rules that I had approved with no owner, reason or review date ([case study](case-study-audit-accuracy.md)). This page is the fix. It says how much risk I accept, and it records every exception I keep.

## Risk acceptance rule

**Approved by the System Owner (@Flashcyber), 2027-01-01.** Ratings come from the 5x5 matrix in the [risk register](Linux_Workstation_Risk_Assessment_Matrix.xlsx), scored **after** controls are in place.

| Rating | Decision | Review |
| :--- | :--- | :--- |
| **Sustainable** | **Acceptable** | Every 12 months |
| **Moderate** | **Tolerable**, only with a written reason | Every 90 days |
| **Severe** | **Not acceptable.** Fix it, or allow it for up to 7 days with a fix date | Before it expires |
| **Critical** | **Not acceptable.** Stop or remove it | Not applicable |

"Tolerable" means I know the risk is there, I have a reason to live with it for now, and I'll look at it again by a set date.

## What counts as an exception

I add an entry **before** I allow any of these permanently:

- Internet access for a general-purpose tool, such as Python, Perl, `curl` or `wget`
- Admin access without a password
- An inbound firewall rule open to any source
- An audit check that stays at WARN or FAIL

When a firewall prompt appears and I'm not sure, I choose a temporary option, not "always".

## Open exceptions

Owner of all three: the System Owner (@Flashcyber).

**What is the Follow-Up Radar?** EXC-002 and EXC-003 exist because of it. It's a small script I use to keep track of things I'm waiting on. Once a day it checks the web pages and dates on my private list, then shows a desktop alert if a page has changed, a date has arrived or a check has failed. It's listed in my [approved inventory](cmdb_baseline.json) as CI-OPS-02, so the inventory shows what's running and this log shows the access it was given.

### EXC-001: The VPN kill switch can be turned off without a password

- **Related risk:** RSK-01
- **What is allowed:** My account can run three exact firewall commands as admin without a password: check the status, block outbound traffic by default, and allow outbound traffic by default.
- **Why I need it:** My kill switch script runs these commands, so I can switch it on and off without typing a password each time.
- **What could go wrong:** A malicious program running under my account could use the "allow" command to turn off the kill switch. If the VPN then dropped, my traffic could leave over my normal connection and reveal my real IP address.
- **What it does not allow:** Any other admin command, or any change to inbound firewall rules.
- **What limits it:** The audit fails if the rule covers anything beyond these three commands. The application firewall still decides which programs can go online.
- **Residual risk:** Low x Medium = **Moderate**
- **Decision:** Tolerated, 2027-01-01
- **Review by:** 2027-04-01

### EXC-002: Any Python program under my account can reach one website

- **Related risk:** RSK-02
- **What is allowed:** Python can make encrypted connections (port 443) to one named website without a prompt.
- **Why I need it:** The Follow-Up Radar checks that site each day for updates.
- **What could go wrong:** The firewall can't tell my script apart from any other Python program. If a malicious one got onto my laptop, it could connect to this website without a prompt. The harm is limited, because it could reach only this one site, and an attacker would need control of that site to receive anything.
- **What it does not allow:** Connections from Python to any other website.
- **What limits it:** One website, one port and my account only. The audit fails if a permanent rule allows Python without limiting the command or destination.
- **Residual risk:** Very Low x Low = **Sustainable**
- **Decision:** Accepted, 2027-01-01
- **Review by:** 2027-04-01, or when I stop following the site

### EXC-003: Any Python program under my account can look up any website address

- **Related risk:** RSK-02
- **What is allowed:** Python can send DNS lookups, which turn a website name into an address, to this computer's own DNS service without a prompt.
- **Why I need it:** The Follow-Up Radar can't find its website without a lookup.
- **What could go wrong:** Lookups aren't limited to one website. A malicious Python program could hide small pieces of data inside lookup requests and send them out without a prompt. This is called DNS tunneling.
- **What it does not allow:** Connecting to the websites it looks up. Those connections are still blocked or need approval.
- **What limits it:** This computer's own DNS service, one port and my account only.
- **Residual risk:** Low x Medium = **Moderate**
- **Decision:** Tolerated, 2027-01-01
- **Review by:** Same as EXC-002

**Why EXC-002 and EXC-003 are exceptions:** my standard is for firewall rules to match both the program and its exact command. These two match the program and the destination instead, because the script passes its code to Python in a way the firewall can't reliably tell apart.

## Closed exceptions

| What was allowed | Created | Removed | Why it was closed |
| :--- | :--- | :--- | :--- |
| Any use of `curl` could reach any website | 2026-12-28 | 2026-12-31 | Too broad. No recorded reason |
| Any Python program could reach any website | 2026-12-30 | 2026-12-31 | Too broad. No recorded reason. Replaced by EXC-002 and EXC-003 |

## Tolerated risks from the register

Two risks are still rated Moderate after controls. **Approved as tolerable by the System Owner (@Flashcyber), 2027-01-01.**

| Risk | What remains | Why it's tolerable | Review by |
| :--- | :--- | :--- | :--- |
| **RSK-02** Outbound traffic | One wrong "always" click on a firewall prompt can still create a broad rule | Programs are blocked by default, and the audit catches permanent rules that allow a general-purpose tool without limiting its command or destination | 2027-04-01 |
| **RSK-05** Disk encryption | Encryption doesn't protect the laptop while it's on and unlocked | It protects the data if the laptop is stolen while it's off | 2027-04-01 |

## At each review

1. Is it still needed? If not, remove it and move it to Closed.
2. Can it be narrower?
3. Is the rating still right?
4. Run the audit, then record the new review date.

## Limits

I own, approve and review these exceptions myself. In an organization, those roles would be separate.
