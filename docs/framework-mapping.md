# How This Project Maps to NIST CSF 2.0, ISO/IEC 27001:2022 and the NIST AI RMF

This page shows which framework outcomes and controls my work supports, where it only partly does, and what it doesn't cover.

**A note on words:** CSF 2.0 and the AI RMF describe *outcomes*, not controls. They say what good looks like, not how to get there. ISO/IEC 27001 is different: its clauses set requirements for a management system, and its Annex A lists 93 reference controls. The other detailed controls in this project come from NIST SP 800-53 and CIS, which are listed in the [risk register](Linux_Workstation_Risk_Assessment_Matrix.xlsx).

**What the ratings mean** (for one personal workstation, not an organization):

- **Supports:** working today, with evidence in this repository
- **Partial:** covers some of the outcome or control
- **Working on:** a gap I've identified

## NIST CSF 2.0: the workstation

| Project work | CSF outcome | Rating | Why |
| :--- | :--- | :--- | :--- |
| RSK-01: scripts and admin rights | **PR.AA-05** Permissions follow least privilege | Supports | Passwordless admin access is limited to three exact commands, and the audit checks it |
| RSK-02: application firewall | **PR.IR-01** Networks are protected from unauthorized access and use | Supports | Programs can't go online unless a rule or prompt allows them |
| RSK-02: firewall exceptions | **ID.RA-07** Changes and exceptions are assessed, recorded and tracked | Working on | Two broad exceptions were approved with no owner, reason or review date ([case study](case-study-audit-accuracy.md)) |
| RSK-03: inbound firewall rules | **PR.IR-01** Networks are protected from unauthorized access and use | Supports | Inbound traffic is denied by default, and the audit flags rules open to any source |
| RSK-04: VPN routing | **PR.DS-02** Data in transit is protected | Partial | The audit checks for leftover bypass settings, but doesn't inspect live traffic |
| RSK-05: disk encryption | **PR.DS-01** Data at rest is protected | Partial | Encryption protects confidentiality. This check doesn't cover integrity or availability |
| RSK-06: identifier scan | **PR.PS-06** Secure development practices are integrated | Partial | The scan and tests run on every push, but there is no formal code review yet |
| Risk register | **ID.RA-05** Likelihood and impact are used to understand and prioritize risk | Supports | Each risk is scored before and after controls |
| Risk scoring method | **GV.RM-06** A standard method is used to calculate and prioritize risk | Supports | One documented 5x5 method is used for every risk |
| Software inventory | **ID.AM-02** Software and services are inventoried | Partial | Tracks selected key components against a baseline |
| Configuration baseline | **PR.PS-01** Configuration management is established and applied | Partial | Detects drift, but reviews aren't on a fixed schedule |
| Audit rebuild | **ID.IM-01** Improvements are identified from evaluations | Supports | Testing the audit exposed weaknesses, which were fixed and retested |

**Not covered:** the Respond and Recover functions, most of Detect, and most of Govern. I haven't tested incident response or a full restore from backup, so I don't claim either.

## ISO/IEC 27001:2022: the workstation

| Project work | ISO 27001 reference | Rating | Why |
| :--- | :--- | :--- | :--- |
| RSK-01: scripts and admin rights | **A.8.2** Privileged access rights | Supports | Passwordless admin access is limited to three exact commands, and the audit checks it |
| RSK-02: application firewall | **A.8.20** Networks security | Supports | Programs can't go online unless a rule or prompt allows them |
| RSK-02: firewall exceptions | **A.8.32** Change management | Working on | Two broad exceptions were approved with no recorded reason or review date ([case study](case-study-audit-accuracy.md)) |
| RSK-03: inbound firewall rules | **A.8.20** Networks security | Supports | Inbound traffic is denied by default, and the audit flags rules open to any source |
| RSK-04: VPN routing | **A.8.20** Networks security | Partial | The audit checks for leftover bypass settings, but doesn't inspect live traffic |
| RSK-05: disk encryption | **A.8.24** Use of cryptography | Partial | Disks are encrypted, but I have no written rules for managing keys |
| RSK-06: identifier scan | **A.8.12** Data leakage prevention | Partial | Catches known identifiers before publishing, not every kind of private information |
| Tests on every push | **A.8.29** Security testing in development and acceptance | Partial | Tests cover the audit logic, not every script or a full security review |
| Software inventory | **A.5.9** Inventory of information and other associated assets | Partial | Tracks selected key components, not information assets |
| Configuration baseline | **A.8.9** Configuration management | Partial | Detects drift, but reviews aren't on a fixed schedule |
| Risk register | **Clause 6.1.2** Information security risk assessment | Partial | Risks have owners and scores, but I haven't written down which ratings are acceptable |
| Audit rebuild | **Clause 10.2** Nonconformity and corrective action | Partial | The cause was found, fixed and retested, but there is no formal corrective action record |

**Not covered:** most of ISO 27001. Clauses 4 to 10 describe a management system for an organization, which one workstation isn't, and there is no Statement of Applicability. I also don't claim **A.5.35** (independent review), because I audit my own work, or **A.8.13** (backup), because I haven't tested a full restore.

## NIST AI RMF 1.0: how I use AI to code

The AI RMF covers risks from AI systems. My workstation controls aren't AI, so I don't map them to it. It does apply to [how I use AI to write code](ai-assisted-development.md). I use AI tools built by others, so outcomes meant for AI developers, such as model fairness testing, are out of scope.

| My practice | AI RMF outcome | Rating | Why |
| :--- | :--- | :--- | :--- |
| I decide what runs and what gets published | **MAP 3.5** Human oversight is defined and documented | Partial | The rule and checklist are written down, but I don't yet record each review |
| AI and human roles are separated | **GOVERN 3.2** Roles for people working with AI are defined | Partial | Documented for one person, not a team |
| Known limits of AI output are stated | **MAP 2.2** Knowledge limits and human oversight of output are documented | Partial | Based on my own experience, not formal testing |
| Checks around outside AI tools | **MAP 4.2** Internal risk controls for third-party AI are identified | Partial | Identifier scanning and limited access are in place. Sandboxing isn't |
| Risks listed with a response for each | **MANAGE 1.3** Responses to priority AI risks are planned and documented | Partial | Responses are planned, but the risks aren't scored yet |
| Scanning files before sharing them with AI | **MEASURE 2.10** Privacy risk is examined and documented | Partial | Catches known identifiers, not every kind of private information |
| Resisting prompt injection | **MEASURE 2.7** AI security and resilience are evaluated | Working on | I've identified the risk but haven't tested for it |
| Understanding the code AI writes | **MAP 3.4** Operator proficiency is defined and assessed | Working on | My goal is to explain every line I publish |

## What I plan to close next

1. **Firewall exceptions (ID.RA-07, A.8.32):** keep a short log with an owner, reason and review date for each permanent exception.
2. **Prompt injection (MEASURE 2.7):** run a harmless test, such as a file with a hidden instruction, and record what the AI tool does.
3. **AI risks (MANAGE 1.3):** score them with the same method as the workstation risks.
4. **Risk acceptance (Clause 6.1.2):** write down which residual ratings I accept, and who decides.

## Sources

- [NIST Cybersecurity Framework 2.0 (NIST CSWP 29)](https://doi.org/10.6028/NIST.CSWP.29)
- [NIST AI Risk Management Framework 1.0 (NIST AI 100-1)](https://doi.org/10.6028/NIST.AI.100-1)
- [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) (paid standard, so only reference numbers and titles appear here)

NIST outcome wording is shortened. This is my own mapping. Neither NIST nor ISO has reviewed or endorsed it, and it is not a claim of compliance or certification.
