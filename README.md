<div align="center">

<img src="assets/banner.svg" alt="Firebase Cost & Security Auditor" width="100%">

# Firebase Cost & Security Auditor

**Find the security rule that lets a stranger read your database, and the query that turns into a surprise bill.**

![Price](https://img.shields.io/badge/price-free-2ea44f)
![Python](https://img.shields.io/badge/python-3.x%20stdlib%20only-3776AB)
![Network](https://img.shields.io/badge/network%20calls-none-555)
![Works with](https://img.shields.io/badge/works%20with-Claude%20Code-8A2BE2)

[Quick start](#quick-start) · [Real output](#real-output) · [Get it on Agensi](https://agensi.io/skills/firebase-cost-security-auditor) · [**Shipping a mobile app? Store Rejection Shield**](https://agensi.io/skills/store-rejection-shield-ios-android)

</div>

---

## What you get

- **Open and test-mode rules** in Firestore, Storage and Realtime Database
- **Committed service-account keys** and Cloud Functions that never check who is calling
- **Surprise-bill traps**: unbounded reads, listeners that are never cancelled, triggers that loop
- **A 0-100 risk score and a ranked report** with file, line and copy-paste fixes. Nothing is changed until you say yes

## Real output

From an actual scan of a test app with flaws planted on purpose:

| Severity | Finding | Where |
|---|---|---|
| CRITICAL | Service-account private key committed | `functions/serviceAccountKey.json:5` |
| CRITICAL | World-open Firestore rule | `firestore.rules:22` |
| CRITICAL | Test-mode rule: open to all until a date | `firestore.rules:17` |
| CRITICAL | Trigger rewrites its own document (infinite loop) | `functions/index.js:12` |
| HIGH | Owner-writable profile document (role escalation) | `firestore.rules:33` |
| HIGH | Realtime listener with no limit | `lib/feed_screen.dart:25` |

**Risk score 100/100 · 6 critical, 20 high, 11 medium, 1 low**

It is static analysis of your repository. It cannot see deployed rules or your billing data.

## Quick start

```bash
git clone https://github.com/hguler-bit/firebase-cost-security-auditor ~/.claude/skills/firebase-cost-security-auditor
```

Then ask your agent:

> Audit my Firebase setup for security and cost problems.

Or run the scanner yourself:

```bash
python3 ~/.claude/skills/firebase-cost-security-auditor/scripts/scan_firebase_repo.py path/to/your/app
```

---

## Your backend is safe. Will the store accept your app?

This skill checks your **Firebase backend**. **Store Rejection Shield** checks the **app itself** for the things App Store and Google Play reviewers reject, then writes the fixes and the review notes.

An app can have perfect security rules and still be rejected: in our test app, `google_sign_in` without Sign in with Apple was enough for a Guideline 4.8 blocker.

| | This skill (free) | [Store Rejection Shield ($15, one-time)](https://agensi.io/skills/store-rejection-shield-ios-android) |
|---|:---:|:---:|
| Firebase security rules and leaked keys | ✅ | — |
| Firebase cost traps | ✅ | — |
| App Store preflight (privacy manifest, Sign in with Apple, account deletion) | — | ✅ |
| Google Play preflight (target API, restricted permissions, signing) | — | ✅ |
| Test server URLs and placeholder text in the app | — | ✅ |
| File-by-file fix plan | Firebase | App Store + Play |
| App Review Notes draft | — | ✅ |
| App Privacy and Data safety draft answers | — | ✅ |

<div align="center">

### [Get Store Rejection Shield for $15 →](https://agensi.io/skills/store-rejection-shield-ios-android)

[See what's inside first](https://github.com/hguler-bit/store-rejection-shield-ios-android)

</div>

---

If this saved you a leaked database or a bad invoice, a ⭐ helps other developers find it.
