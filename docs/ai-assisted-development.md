# How I Use AI to Code

I build these projects with AI assistance, and I'm open about that. I'm also still learning, so this page separates the checks I already use from the ones I'm working on.

**My rule: AI can suggest and write. I decide what runs, what gets published and what I claim.**

## What AI does, and what I do

| AI assistance | My responsibility |
| :--- | :--- |
| Drafts scripts, tests and documentation | Set the goal and the risks that matter |
| Reviews my work and points out gaps | Decide which findings are valid and what to change |
| Explains errors and unfamiliar code | Run it on my own system and verify the result |
| Prepares files for review | Approve and publish every change myself |

## Risks and checks

| Risk | What could go wrong | In place now | Working on |
| :--- | :--- | :--- | :--- |
| **Prompt injection** | Text hidden in a web page, file or repository tells the AI to do something I didn't ask for | I run commands and publish changes myself | Treating all outside content as untrusted, and keeping it away from sessions that can reach sensitive files |
| **Too much access** | An AI tool can change or reach more than the task needs | Firewall rules limit which programs can go online; passwordless admin access is limited to three commands | Starting AI tools inside one project folder, with approval required for changes and sandboxing turned on |
| **Sensitive data exposure** | I share private details with an AI service, or publish them | Automated scan for identifiers before I share or publish | Making a clean copy the default for every AI session |
| **Wrong or overconfident output** | Code runs but doesn't prove what it claims | Regression tests on every push; results checked on a real system | Reading every changed line, and being able to explain it, before I commit |
| **Unsafe dependencies** | AI suggests a package that is vulnerable, malicious or doesn't exist | These scripts use only Python's standard library | A short check of source, maintainer and history before adding any package |

These risks overlap with the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/), which covers prompt injection, sensitive information disclosure, supply chain risk and excessive agency. I've also [mapped these practices to the NIST AI Risk Management Framework](framework-mapping.md#nist-ai-rmf-10-how-i-use-ai-to-code).

## My checklist before I run or publish AI-written code

1. Do I understand what it does? If not, I ask or look it up before running it.
2. Does it read, change or delete anything? Read-only comes first, and changes get a backup.
3. Does it need admin rights or internet access? If so, why?
4. Did I test a case that **should fail**, not just one that should pass?
5. Did the identifier scan pass?
6. Can I explain the change in plain words?

## What I've learned so far

- **A label isn't a control.** A file I had marked "sanitized" still contained device identifiers, and I had already shared it with AI tools. That's why I now scan files instead of trusting the name.
- **AI-written checks need checking too.** My first audit could report a pass for tests it never ran. [Read the case study](case-study-audit-accuracy.md).
- **AI can sound sure and be wrong.** I've had confident troubleshooting advice turn out to blame the wrong cause. Testing settled it.
