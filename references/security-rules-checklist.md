# Security rules & Auth hardening checklist

Secure replacements for each `FB-SEC-*` rule. Rules snippets are `rules_version = '2'`. Always test in the Emulator before deploying.

Three facts to keep in mind while auditing:

1. **Rules do not filter.** A rule cannot turn a broad query into a narrow one; the query itself must satisfy the rule. That is why overly broad reads fail in production but pass in "test mode".
2. **The Admin SDK ignores rules.** Cloud Functions and any server code need their own authorization.
3. **`request.auth != null` is true for anonymous users.** If anonymous sign-in is enabled anywhere, an auth-only rule is effectively public.

---

## FB-SEC-001 / FB-SEC-002 - World-open rules and test-mode time-bombs

```
// BAD: open to the internet
match /{document=**} { allow read, write: if true; }

// BAD: console "test mode"; open until the date, then the app breaks
match /{document=**} { allow read, write: if request.time < timestamp.date(2026, 3, 1); }
```

Replace with per-collection rules and a default deny:

```
match /databases/{database}/documents {
  match /users/{userId} {
    allow read: if request.auth != null && request.auth.uid == userId;
  }
  match /{document=**} { allow read, write: if false; }   // default deny, explicit for readers
}
```

Deliberately public data is fine, but say so and scope it: `allow get: if true;` on `/public_posts/{id}` plus `allow list: if request.query.limit <= 50;`. A public `list` with no limit is both a scraping and a billing hole.

Realtime Database equivalent:

```json
{ "rules": { ".read": false, ".write": false,
  "users": { "$uid": { ".read": "$uid === auth.uid", ".write": "$uid === auth.uid" } } } }
```

## FB-SEC-003 - Auth-only checks

```
// BAD: any signed-in (or anonymous) user can read/write every order
match /orders/{orderId} { allow read, write: if request.auth != null; }
```

Fix with ownership:

```
match /orders/{orderId} {
  allow read:   if request.auth != null && resource.data.ownerId == request.auth.uid;
  allow create: if request.auth != null && request.resource.data.ownerId == request.auth.uid;
  allow update: if request.auth != null && resource.data.ownerId == request.auth.uid
                && request.resource.data.ownerId == resource.data.ownerId;   // owner is immutable
  allow delete: if false;
}
```

Role-based access, cheapest first:

```
function isAdmin() { return request.auth != null && request.auth.token.admin == true; }   // custom claim: no read billed
// Slower and billed per request:
// get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin'
```

Custom claims are set from the Admin SDK (`setCustomUserClaims`) and reach the client on the next token refresh. Reject anonymous users where it matters: `request.auth.token.firebase.sign_in_provider != 'anonymous'`.

## FB-SEC-004 - No schema / field / type validation

An ownership check alone still lets the owner write anything: wrong types, huge strings, extra fields, a forged `createdAt`.

```
function validPost(d) {
  return d.keys().hasOnly(['title', 'body', 'authorId', 'likes', 'createdAt'])
      && d.title is string && d.title.size() > 0 && d.title.size() <= 120
      && d.body is string  && d.body.size() <= 5000
      && d.authorId == request.auth.uid
      && d.likes is int
      && d.createdAt == request.time;
}
match /posts/{postId} {
  allow create: if request.auth != null && validPost(request.resource.data);
  allow update: if request.auth != null && resource.data.authorId == request.auth.uid
                && validPost(request.resource.data);
}
```

Enums: `request.resource.data.status in ['draft', 'published']`. Types: `is string`, `is int`, `is float`, `is bool`, `is timestamp`, `is list`, `is map`.

## FB-SEC-005 - Owner-writable profile (role self-escalation)

```
// BAD: the user can write { role: 'admin', plan: 'pro', credits: 9999 } onto their own doc
match /users/{userId} {
  allow create, update: if request.auth != null && request.auth.uid == userId;
}
```

Fix: whitelist client-writable fields and freeze privileged ones.

```
match /users/{userId} {
  allow create: if request.auth.uid == userId
                && request.resource.data.keys().hasOnly(['displayName', 'photoUrl', 'createdAt'])
                && request.resource.data.displayName is string;
  allow update: if request.auth.uid == userId
                && !request.resource.data.diff(resource.data).affectedKeys()
                     .hasAny(['role', 'plan', 'credits', 'isAdmin']);
}
```

Better: keep privileged fields out of the user-writable document altogether (a separate `/user_private/{uid}` writable only by Admin SDK code, or custom claims). Phase 2 must check whether the document really stores such fields; if not, downgrade.

## FB-SEC-006 / FB-SEC-007 - Storage size and type

```
service firebase.storage {
  match /b/{bucket}/o {
    match /users/{userId}/{allPaths=**} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if request.auth != null && request.auth.uid == userId
                   && request.resource.size < 5 * 1024 * 1024
                   && request.resource.contentType.matches('image/(jpeg|png|webp)');
    }
  }
}
```

- Without a size limit, one account can upload multi-gigabyte files (storage and egress cost).
- Without a content-type check, users can host arbitrary files from your bucket. Avoid allowing `image/svg+xml` or `text/html` for user content.
- `contentType` is client-declared metadata; for strong guarantees validate the bytes in a Cloud Function.
- Cross-service checks: `firestore.get(/databases/(default)/documents/users/$(request.auth.uid)).data.role == 'admin'` works in Storage rules, but each lookup is a billed Firestore read (and the number of documents per rules evaluation is capped).
- Public reads on user uploads (`allow read;`) are hotlinkable and bill you for the egress. Prefer authenticated reads or a CDN with caching.

## FB-SEC-008 - Service-account keys and secrets in the repo

- A file with `"type": "service_account"` or a `-----BEGIN PRIVATE KEY-----` block grants Admin SDK power (bypasses all rules). **Revoke the key** in Google Cloud Console (IAM and Admin, Service Accounts, Keys), then create a replacement only if you truly need a key.
- Cloud Functions and Cloud Run already run with Application Default Credentials: `admin.initializeApp()` needs no key file.
- Purge the file from git history (`git filter-repo` or BFG), rotate anything that was ever beside it, add the pattern to `.gitignore`, and enable secret scanning on the host.
- Firebase **web API keys** (`AIza...`) are identifiers, not secrets. Protect the backend with rules, App Check and API-key restrictions instead of trying to hide them.

## FB-SEC-009 - Cloud Functions without caller checks

```js
// Callable v2: verify identity and, ideally, the app
const { onCall, HttpsError } = require('firebase-functions/v2/https');
exports.deleteMyData = onCall({ enforceAppCheck: true }, async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first.');
  const uid = request.auth.uid;                     // never trust a uid from request.data
  await admin.firestore().doc(`users/${uid}`).delete();
});
```

v1 callables use `(data, context)` and `context.auth`. For HTTP functions verify the ID token yourself:

```js
exports.exportMine = onRequest(async (req, res) => {
  const token = (req.header('authorization') || '').replace(/^bearer\s+/i, '');
  if (!token) return res.sendStatus(401);
  let user;
  try { user = await admin.auth().verifyIdToken(token); } catch { return res.sendStatus(401); }
  // ...use user.uid, and bound the query
});
```

Webhooks (Stripe and similar) are legitimately public but must verify the provider's signature. Cap spend with `maxInstances`.

---

## Auth hygiene

- Disable sign-in providers you do not use; decide deliberately whether anonymous auth is on.
- Enable email-enumeration protection and rate limits where available.
- Do not put authorization data in the ID-token-visible profile fields users can edit.
- After changing custom claims, force a token refresh on the client.

## Testing and deploying rules

```bash
firebase emulators:start --only firestore,storage        # run the app against local rules
```

Write unit tests with `@firebase/rules-unit-testing`: `initializeTestEnvironment`, then `assertSucceeds` for the owner path and `assertFails` for another user, an anonymous user, a wrong type and an oversized upload. Deploy only after those pass: `firebase deploy --only firestore:rules,storage` (a user action, not part of this skill's auto-fixes).

## Pre-launch security checklist

- [ ] No `if true` and no expiring time-bomb rules in any rules file.
- [ ] Every collection the client touches has an explicit rule; default deny at the bottom.
- [ ] Reads and writes check ownership or a role, not just `request.auth != null`.
- [ ] Writes validate keys, types, sizes and immutable fields; users cannot self-assign roles.
- [ ] List queries are capped (`request.query.limit`).
- [ ] Storage writes cap size and content type; reads are authenticated or cached.
- [ ] Realtime Database root is `false/false` with scoped child rules and `.validate`.
- [ ] No service-account JSON or private key in git, and none ever pushed.
- [ ] Callable functions check `auth` (and App Check); HTTP functions verify tokens or signatures.
- [ ] Rules covered by emulator tests that include failing cases.
