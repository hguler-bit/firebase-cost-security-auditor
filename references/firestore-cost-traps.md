# Firestore & Firebase cost traps

Billing formulas plus the real leak patterns behind each `FB-COST-*` rule, with fixes for Flutter/Dart, JS/TS, Swift and Kotlin.

> **Prices are inputs, not facts to memorize.** The figures below are Firestore **Standard edition, us-central1**, as published in the Firebase docs on 2026-12-15. Regions differ and prices change. Always link https://firebase.google.com/docs/firestore/pricing and say "estimate" in the report.

## 1. What gets billed

| Item | Price (us-central1) | Free per day |
|------|---------------------|--------------|
| Document read | $0.03 / 100k = **$0.30 / 1M** | 50,000 |
| Document write | $0.09 / 100k = **$0.90 / 1M** | 20,000 |
| Document delete | $0.01 / 100k = **$0.10 / 1M** | 20,000 |

Rules of thumb from the pricing page:

- **Reads are per document returned**, not per query. A query that matches 5,000 documents is 5,000 reads even if the screen shows ten.
- **A realtime listener bills one read per document in the initial result set, then one read each time a document in that result set is added or updated** (and when one leaves the set because it changed). Deleting a document is not billed as a read for listeners.
- **Reconnects can re-bill the whole result set.** With offline persistence on, a listener disconnected for more than 30 minutes is billed as a brand-new query; with persistence off, every reconnect is.
- **Security-rule lookups cost reads.** `get()` / `exists()` inside rules are billed as document reads (and `firestore.get()` from Storage rules too).
- **Aggregation queries** (`count()`, `sum()`, `average()`) are billed by index entries read, far cheaper than downloading the documents. Queries with at most one range field are exempt from index-entry read charges.
- Writes include index updates in the Standard edition; indexes cost storage.

## 2. Formulas

```
daily_reads   = DAU x sessions_per_day x docs_returned_per_session
              + listener_fanout                      (see below)
listener_fanout = concurrent_listeners x changed_docs_in_their_result_set_per_day
monthly_cost  = max(0, daily_reads - 50_000) x 30 x ($0.30 / 1_000_000)

trigger_loop_writes_per_day = writes_per_second_per_doc x 86_400 x docs_in_loop
monthly_loop_cost = max(0, loop_writes_per_day - 20_000) x 30 x ($0.90 / 1_000_000)   # plus function invocations/compute, billed separately
```

### Worked examples at 10,000 DAU

| Scenario | Math | Monthly |
|----------|------|---------|
| `posts` has 5,000 docs, feed does an unbounded `get()` / `snapshots()`, 3 opens per user per day | 10,000 x 3 x 5,000 = 150,000,000 reads/day; (150,000,000 - 50,000) x 30 x $0.30/1M | **about $1,350** |
| Same feed with `limit(20)` | 10,000 x 3 x 20 = 600,000 reads/day; (600,000 - 50,000) x 30 x $0.30/1M | **about $4.95** |
| Listener fan-out: 2,000 concurrent listeners on an unbounded `posts` query, a like counter on the post docs written 50,000 times/day | 2,000 x 50,000 = 100,000,000 reads/day; (100,000,000 - 50,000) x 30 x $0.30/1M | **about $900** |
| Trigger loop: 100 documents each rewritten about 5 times/second | 5 x 86,400 x 100 = 43,200,000 writes/day; (43,200,000 - 20,000) x 30 x $0.90/1M | **about $1,166 in writes alone**, plus function invocations |
| Client-side filter: fetch 5,000 docs to show 10 | 500x the reads of `where(...).limit(10)` | 500x |
| Uncached Storage images: 10,000 DAU x 20 images x 300 KB | about 60 GB/day = 1,800 GB/month x your Cloud Storage egress price | depends on cache hit rate |

State the assumptions (DAU, sessions, documents) in the report so the user can plug in their own numbers.

## 3. Pattern catalog

### FB-COST-001 / FB-COST-002 - Unbounded listener / unbounded read

Why it costs: every document in the collection is a read, on every open, and a listener keeps billing for every later change.

```dart
// BAD (Dart)
FirebaseFirestore.instance.collection('posts').snapshots();

// GOOD: bounded page, newest first, cursor for the next page
final first = db.collection('posts').orderBy('createdAt', descending: true).limit(20);
final next  = db.collection('posts').orderBy('createdAt', descending: true)
                .startAfterDocument(lastVisible).limit(20);
```

```ts
// BAD (JS/TS modular)
onSnapshot(collection(db, 'posts'), cb);
// GOOD
const q = query(collection(db, 'posts'), orderBy('createdAt', 'desc'), limit(20));
const next = query(collection(db, 'posts'), orderBy('createdAt', 'desc'), startAfter(lastDoc), limit(20));
```

```swift
// GOOD (Swift)
let first = db.collection("posts").order(by: "createdAt", descending: true).limit(to: 20)
let next  = db.collection("posts").order(by: "createdAt", descending: true).start(afterDocument: last).limit(to: 20)
```

```kotlin
// GOOD (Kotlin)
val first = db.collection("posts").orderBy("createdAt", Query.Direction.DESCENDING).limit(20)
val next  = db.collection("posts").orderBy("createdAt", Query.Direction.DESCENDING).startAfter(lastVisible).limit(20)
```

Counting rows? Do not download them. Use an aggregation: JS `getCountFromServer(q)`, Dart `query.count().get()`, Swift `query.count.getAggregation(source: .server)`, Kotlin `query.count().get(AggregateSource.SERVER)`.

You can also make the server enforce page size so a buggy client cannot run away: `allow list: if request.query.limit <= 50;` (see the security checklist).

False-positive notes: a chain that already narrows to a handful of documents (`where('userId', '==', uid)` on a per-user collection) is lower risk, and the scanner marks it `confidence: medium`. A limit applied through a variable the scanner could not resolve is also a false positive; verify in Phase 2.

### FB-COST-003 - Listener never released

Why it costs: the listener keeps running after the screen is gone, so every change in the result set is billed forever (and stacks up each time the screen is reopened).

```dart
// GOOD (Flutter)
StreamSubscription<QuerySnapshot>? _sub;
@override void initState() {
  super.initState();
  _sub = db.collection('notifications').where('userId', isEqualTo: uid).limit(50)
      .snapshots().listen((s) => setState(() => _unread = s.size));
}
@override void dispose() { _sub?.cancel(); super.dispose(); }
```

Create streams once (in `initState` or a provider), not inside `build()`: a stream created in `build()` is re-subscribed on every rebuild. In Riverpod use `StreamProvider.autoDispose`.

```tsx
// GOOD (React)
useEffect(() => {
  const unsub = onSnapshot(q, (snap) => setPosts(snap.docs.map(d => d.data())));
  return () => unsub();               // runs on unmount
}, []);
```

```swift
// GOOD (Swift): keep the registration and remove it
private var listener: ListenerRegistration?
override func viewDidLoad() { listener = query.addSnapshotListener { ... } }
deinit { listener?.remove() }           // or viewDidDisappear for screens that reappear
```

```kotlin
// GOOD (Kotlin)
private var registration: ListenerRegistration? = null
override fun onStart() { super.onStart(); registration = query.addSnapshotListener { s, e -> ... } }
override fun onStop()  { registration?.remove(); super.onStop() }
// Flow: callbackFlow { val r = query.addSnapshotListener { ... }; awaitClose { r.remove() } }
```

Phase 2 must confirm disposal really happens on every path: a `dispose()` that exists but cancels a different subscription is the classic miss.

### FB-COST-004 - Client-side filtering

Why it costs: you pay for every document downloaded, not for the ones displayed.

```dart
// BAD
final snap = await db.collection('posts').get();
final hot = snap.docs.where((d) => d['likes'] > 100).toList();
// GOOD
final snap = await db.collection('posts').where('likes', isGreaterThan: 100).orderBy('likes', descending: true).limit(20).get();
```

Free-text search is not a Firestore query. If the filter is "contains text", use a search service (Algolia, Typesense, Meilisearch) or a prefix range query (`>= term` and `<= term + ''`), not a full download.

### FB-COST-005 - Composite index not declared

A query combining an equality filter with an `orderBy` on a different field, or several filters including a range, needs a composite index. Without it the query fails with `FAILED_PRECONDITION`, and teams often "fix" that by fetching everything and filtering on the client (FB-COST-004). Declare it:

```json
{
  "indexes": [
    {
      "collectionGroup": "posts",
      "queryScope": "COLLECTION",
      "fields": [
        { "fieldPath": "category",  "order": "ASCENDING" },
        { "fieldPath": "createdAt", "order": "DESCENDING" }
      ]
    }
  ],
  "fieldOverrides": []
}
```

Deploy with `firebase deploy --only firestore:indexes` (user action). The scanner reports this at `confidence: medium`: it only knows an index file does not mention those fields, so confirm against the console's index tab or the emulator error.

### FB-COST-006 - Trigger rewrites its own document (infinite loop)

Why it costs: each write re-fires the trigger, which writes again. The Firebase docs warn that writing to the document that triggered a function risks an infinite loop and must exit early when nothing needs changing.

```js
// BAD (v1): the touchedAt write fires onUpdate again, forever
exports.touchPost = functions.firestore.document('posts/{postId}').onUpdate((change) =>
  change.after.ref.update({ touchedAt: FieldValue.serverTimestamp() }));

// GOOD: only act on a real change, and never on your own write
exports.countNameChanges = functions.firestore.document('users/{userId}').onUpdate((change) => {
  const before = change.before.data(), after = change.after.data();
  if (before.name === after.name) return null;                 // guard
  return change.after.ref.set({ nameChanges: (after.nameChanges || 0) + 1 }, { merge: true });
});
```

```js
// GOOD (v2): compare, or write to a different document
const { onDocumentUpdated } = require('firebase-functions/v2/firestore');
exports.onProfile = onDocumentUpdated('users/{uid}', async (event) => {
  const { before, after } = event.data;
  if (before.get('name') === after.get('name')) return;
  await event.data.after.ref.set({ nameChanges: FieldValue.increment(1) }, { merge: true });
});
```

Cross-file loops (A writes B, B writes A) and counters stored in the watched collection are invisible to the scanner, so trace them by hand in Phase 2. Safety nets: set `maxInstances` (for example `setGlobalOptions({ maxInstances: 10 })` in v2) and create Google Cloud **budget alerts**. Budgets alert; they do not cap spend by default.

### FB-COST-007 - Writes inside a loop without batching

```ts
// BAD: N sequential round-trips
for (const doc of stale.docs) await db.collection('archive').doc(doc.id).set(doc.data());

// GOOD (Admin SDK): BulkWriter handles batching, parallelism and retries
const writer = db.bulkWriter();
stale.docs.forEach((d) => writer.set(db.collection('archive').doc(d.id), d.data()));
await writer.close();

// GOOD (client SDKs): WriteBatch, at most 500 writes per batch
const batch = writeBatch(db);
docs.forEach((d) => batch.set(doc(db, 'archive', d.id), d.data()));
await batch.commit();
```

Be precise in the report: **batching does not reduce the per-document write charge.** It cuts round-trips, function runtime (billed per GB-second), partial-failure states and latency. Real write-bill savings come from *not writing*: debounce high-frequency updates (location pings, typing indicators, progress counters), write only fields that changed, and aggregate counters in memory or with `FieldValue.increment` on a sharded counter. Firestore also documents a soft limit of roughly one sustained write per second to a single document; verify the current figure on the quotas page. Note that `serverTimestamp()`, `arrayUnion`, `arrayRemove` and `increment` each count as an additional write against the 500-write limit inside a transaction.

### FB-COST-008 - Storage media with no cache layer

Why it costs: every view downloads the file again, so egress scales with views instead of with unique files.

```dart
// Flutter: use a disk cache instead of Image.network
CachedNetworkImage(imageUrl: url)            // package: cached_network_image
```

- Do not call `getDownloadURL()` per item per build. Resolve it once at upload time and store the URL in the Firestore document.
- Serve thumbnails for lists (for example with the Resize Images extension) and the full image only on the detail screen.
- On web, set `Cache-Control` on the object (FB-COST-009) so the browser and CDN can reuse it.

### FB-COST-009 - Upload without Cache-Control

```dart
await ref.putFile(file, SettableMetadata(cacheControl: 'public,max-age=31536000'));
```

```ts
await uploadBytes(ref, file, { cacheControl: 'public,max-age=31536000' });
```

```swift
let md = StorageMetadata(); md.cacheControl = "public,max-age=31536000"
```

```kotlin
val md = storageMetadata { cacheControl = "public,max-age=31536000" }
```

Only use a long `max-age` with immutable object names (content hash or unique id). If you overwrite the same path, use a short `max-age` or users keep the old file. Existing objects can be patched with `updateMetadata`.

## 4. Traps the scanner cannot see (Phase 2 checklist)

- **N+1 reads**: fetch a list, then `get()` each item's author/child inside a loop. Denormalize the few fields the list needs.
- **Polling**: `Timer.periodic` / `setInterval` + `get()` instead of one bounded listener.
- **Rules that call `get()` / `exists()`** on every request: each is a billed read, multiplied by every document in a list query. Prefer custom claims for roles.
- **Collection-group listeners** with no limit and no `where`.
- **Realtime Database root listeners** (`ref('/').onValue`): RTDB bills bandwidth and storage, and a root listener downloads the whole tree.
- **Chatty Cloud Functions logging**: logs are billed per GiB beyond the free allowance; a function that logs whole documents on every trigger adds up.
- **Deleting from the client**: large recursive deletes issued as per-document client calls.
- **Missing App Check / abuse limits**: scraping bots pay-per-read you. Enforce App Check on callables and consider `request.query.limit` caps in rules.
- **Cron / scheduled functions** that scan a whole collection each run instead of an indexed `where` on a "needs processing" flag.

## 5. Guardrails to recommend

1. Google Cloud Billing **budget alerts** at 50 / 90 / 100 percent (alerts only, not a hard cap).
2. `maxInstances` on every function, and a short `timeoutSeconds`.
3. Rules-level page-size caps: `allow list: if request.query.limit <= 50;`.
4. App Check enforced on callables and, where supported, on Firestore / Storage.
5. A weekly look at the Firestore usage tab (reads / writes / deletes per day) so a loop shows up in hours, not at invoice time.
