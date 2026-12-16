<!--
TEMPLATE - fill every {{placeholder}}, delete this comment and any section with no content (keep headings that say "none").
Rules: cite exact file:line from scanner output or files you read; use the badges below; never paste secret values;
Risk Score = min(100, 25*CRITICAL + 10*HIGH + 4*MEDIUM + 1*LOW) over CONFIRMED findings only.
Badges: CRITICAL = 🔴   HIGH = 🟠   MEDIUM = 🟡   LOW = 🔵
-->

# Firebase Cost & Security Audit - {{project_name}}

| | |
|---|---|
| **Date** | {{YYYY-MM-DD}} |
| **Scope** | {{path scanned}} - {{files_scanned}} files ({{stacks: Flutter / React / iOS / Android / Functions}}) |
| **Firebase products seen** | {{Firestore, Storage, RTDB, Functions, Auth}} |
| **Method** | Deterministic scanner v{{scanner_version}} + manual verification of every finding |
| **Not verified** | Deployed rules, live billing data, Cloud Monitoring (repo-only audit) |

## 1. Executive summary

**Risk Score: {{score}} / 100 - {{band}}**
(0-19 Low, 20-49 Moderate, 50-79 High, 80-100 Critical. Scanner raw score {{raw_score}} before verification.)

| Severity | Confirmed | Removed as false positive |
|----------|-----------|---------------------------|
| 🔴 CRITICAL | {{n}} | {{n}} |
| 🟠 HIGH | {{n}} | {{n}} |
| 🟡 MEDIUM | {{n}} | {{n}} |
| 🔵 LOW | {{n}} | {{n}} |

**Security:** {{n}} findings. **Cost:** {{n}} findings.

**Top 3 to fix first**
1. {{finding id}} - {{one-line consequence}} (`{{file}}:{{line}}`)
2. {{finding id}} - {{one-line consequence}} (`{{file}}:{{line}}`)
3. {{finding id}} - {{one-line consequence}} (`{{file}}:{{line}}`)

{{Two sentences in plain language: can a stranger read or write your data today, and what is the worst-case bill pattern.}}

## 2. Cost impact estimate

Assumptions (replace with real numbers if the user has them): **{{DAU}} daily active users**, {{sessions}} sessions/day, {{docs}} documents in the affected collection(s). Firestore Standard edition, us-central1 list prices checked {{date}}: $0.30 per 1M reads, $0.90 per 1M writes, 50k free reads/day, 20k free writes/day. Verify at https://firebase.google.com/docs/firestore/pricing. These are **estimates**.

| Finding | Formula | Today (est./month) | After fix (est./month) |
|---------|---------|--------------------|------------------------|
| {{FB-COST-xxx at file:line}} | {{DAU x sessions x docs ...}} | {{$}} | {{$}} |
| {{...}} | {{...}} | {{$}} | {{$}} |

**Estimated monthly cost at risk: {{$ today}} -> {{$ after fixes}}** ({{percent}} reduction). {{One sentence on the worst runaway scenario, e.g. a trigger loop, and the guardrail that would have stopped it: budget alert, maxInstances.}}

## 3. Prioritized findings

Order: CRITICAL, HIGH, MEDIUM, LOW; security before cost within a severity. One block per finding.

### {{badge}} {{N}}. {{rule_id}} - {{title}}

- **Where:** `{{file}}:{{line}}`  |  **Severity:** {{badge}} {{SEVERITY}}  |  **Confidence:** {{high/medium}}  |  **Status:** {{confirmed / downgraded from X / reviewer-found}}
- **Evidence:**
  ```{{lang}}
  {{offending snippet, exact, with its line number}}
  ```
- **Why it matters:** {{who can exploit it, or how the cost scales (use the formula)}}
- **Fix (copy-paste):**
  ```diff
  - {{old line}}
  + {{new line}}
  ```
- **Verify:** {{emulator test or console check that proves it is fixed}}

{{...repeat for every confirmed finding...}}

## 4. Architectural findings (found by review, not by regex)

{{Trigger loops across files, role escalation paths, listener lifecycles, rules-vs-queries mismatches. Same block format as section 3, or "none".}}

## 5. False positives and downgrades

| Scanner finding | Decision | Reason |
|-----------------|----------|--------|
| {{rule_id file:line}} | {{removed / downgraded}} | {{e.g. limit applied in PaginationController.dart:42}} |

## 6. Copy-paste fixes appendix

{{Full hardened rules files or consolidated diffs, grouped by file, ready to apply. Include firestore.indexes.json entries.}}

## 7. Next steps

- [ ] {{Revoke leaked key / rotate credentials (user action)}}
- [ ] {{Apply Tier A fixes}}
- [ ] {{Decide Tier B fixes}}
- [ ] Add emulator rules tests including failing cases
- [ ] Set Google Cloud budget alerts and `maxInstances` on functions
- [ ] Re-run the scanner and confirm the score dropped

## 8. Apply fixes?

I can apply the fixes for you. Nothing has been changed so far.

- **Tier A (safe, behavior-preserving):** {{list}}
- **Tier B (needs your decision):** {{list}}

Reply with "apply Tier A", "apply all", or the finding numbers you want. I will re-run the scanner afterwards and show the new score. Deploying rules (`firebase deploy`) stays your step.
