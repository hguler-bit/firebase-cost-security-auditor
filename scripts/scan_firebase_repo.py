#!/usr/bin/env python3
"""firebase-cost-security-auditor scanner v1.0.0 - Firebase rule holes + "surprise bill" traps.
Python 3 stdlib only, self-contained. Usage: python3 scan_firebase_repo.py [path=.]
[--min-severity LOW|MEDIUM|HIGH|CRITICAL] [--include-tests] [--compact]
Prints ONE JSON document. Exit 0 = scan finished (findings are not errors); 2 = bad path."""
import argparse, bisect, json, os, re, sys

# -- lookup tables
RULES = {  # id: (default severity, title, one-line fix)
    "FB-SEC-001": ("CRITICAL", "World-open rule (no real condition)", "Require ownership/role checks; end with a default-deny match."),
    "FB-SEC-002": ("CRITICAL", "Test-mode rule: open to all until a date", "Delete it; write real per-collection rules."),
    "FB-SEC-003": ("HIGH", "Auth-only check: any signed-in user passes", "Add ownership (request.auth.uid == resource.data.ownerId) or role check."),
    "FB-SEC-004": ("MEDIUM", "Write rule without schema / field / type validation", "Validate request.resource.data (is string, .size(), keys().hasOnly([..]))."),
    "FB-SEC-005": ("HIGH", "Owner-writable profile doc, no field restriction (role escalation)", "Forbid role fields: !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role'])."),
    "FB-SEC-006": ("HIGH", "Storage write rule without an upload size limit", "Add request.resource.size < 5 * 1024 * 1024."),
    "FB-SEC-007": ("MEDIUM", "Storage write rule without a contentType restriction", "Add request.resource.contentType.matches('image/.*')."),
    "FB-SEC-008": ("CRITICAL", "Service-account / private key committed", "Revoke the key now, purge git history, load secrets from env."),
    "FB-SEC-009": ("HIGH", "Cloud Function without caller authentication", "Check context.auth (onCall) or verifyIdToken / App Check (onRequest)."),
    "FB-COST-001": ("HIGH", "Unbounded realtime listener (no limit)", "Add .limit(n) + cursor pagination; each changed doc bills a read."),
    "FB-COST-002": ("HIGH", "Unbounded collection read (no limit)", "Add .limit(n) + startAfter pagination, or count()."),
    "FB-COST-003": ("HIGH", "Realtime listener is never unsubscribed", "Keep the handle; cancel/remove it in dispose()/onDestroy()/effect cleanup."),
    "FB-COST-004": ("MEDIUM", "Client-side filtering of fetched documents", "Move the predicate into where(): you pay per document downloaded."),
    "FB-COST-005": ("MEDIUM", "Query likely needs an undeclared composite index", "Declare it in firestore.indexes.json."),
    "FB-COST-006": ("CRITICAL", "Trigger rewrites its own doc, no guard (infinite loop)", "Compare before/after and return early when nothing changed."),
    "FB-COST-007": ("MEDIUM", "Firestore writes inside a loop without batching", "Use WriteBatch (500 ops) / BulkWriter."),
    "FB-COST-008": ("MEDIUM", "Storage media loaded with no cache layer", "Use cached_network_image / HTTP caching; avoid per-item getDownloadURL()."),
    "FB-COST-009": ("LOW", "Storage upload without Cache-Control metadata", "Set cacheControl: 'public,max-age=31536000' on upload."),
}
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
WEIGHT = dict(zip(SEVS, (25, 10, 4, 1)))
SKIP_DIRS = {"node_modules", ".git", "build", ".dart_tool", "Pods", "dist", ".gradle", ".idea", "venv", ".venv", "env",
             "__pycache__", ".next", ".nuxt", "coverage", ".firebase"}
TEST_DIRS = {"test", "tests", "__tests__", "integration_test", "androidTest", "e2e"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
SRC_EXT = JS_EXT | {".dart", ".swift", ".kt", ".kts", ".java"}

P = r"\((?:[^()]|\([^()]*\))*\)"  # parenthesised group, one nesting level
TERM = re.compile(r"\.\s*(get|getDocuments|snapshots|onSnapshot|addSnapshotListener|snapshotPublisher)\s*[({]")
LIVE = {"snapshots", "onSnapshot", "addSnapshotListener", "snapshotPublisher"}
LIMIT = re.compile(r"\blimit\w*\s*\(")
AGG = re.compile(r"\.\s*(?:count|aggregate|sum|average)\s*\(")
WHERE = re.compile(r"\bwhere\w*\s*\(")
RANGE = re.compile(r"[Gg]reaterThan|[Ll]essThan|isNotEqualTo|whereNotIn|['\"](?:<|>|<=|>=|!=|not-in)['\"]")
CLIENT_FILTER = re.compile(r"\.\s*(?:docs|documents)\s*\.\s*(?:where|filter|firstWhere|singleWhere|any|find)\s*[({]"
                           r"|\btoObjects\s*(?:<[^>]*>)?\s*\([^)]*\)\s*\.\s*(?:filter|where)\s*[({]")
LOOP = re.compile(r"\b(?:for|while)\s*\(|\bfor\s+[\w,\s()]+\s+in\s+[^{;\n]*\{|\.(?:forEach|map)\s*[({]")
WRITE = re.compile(r"(?:\.\s*(?:doc|document|collection)\s*" + P + r"|\b(?:ref|docRef|reference)\w*)\s*\.\s*"
                   r"(?:set|update|delete|add|setData|updateData|addDocument)\s*\(|(?<![.\w])(?:setDoc|addDoc|updateDoc|deleteDoc)\s*\(")
TRIGGER = re.compile(r"\.\s*(?:onWrite|onUpdate)\s*\(|(?<![.\w])(?:onDocumentWritten|onDocumentUpdated)\s*\(")
LOOP_GUARD = re.compile(r"\.before\b|\bbefore\.|[iI]sEqual|\bif\s*\([^)]*(?:[=!]==?|processed|handled|already|skip)[^)]*\)\s*\{?\s*return\b")
UPLOAD = re.compile(r"(?<!\w)(?:put(?:File|Data|String|Bytes)|upload(?:Bytes|String|BytesResumable))\s*\(")
RULE_TOKENS = re.compile(r"\bmatch\s+(?P<p>\S+)\s*\{|\bfunction\s+(?P<f>\w+)\s*\([^)]*\)\s*\{"
                         r"|\ballow\s+(?P<ops>[\w\s,]+?)\s*(?::\s*if\s+(?P<c>[^;]*?))?\s*;|(?P<o>\{)|(?P<x>\})")
VALID = re.compile(r"\bis\s+(?:string|int|float|number|bool|timestamp|map|list|latlng|path)\b|keys\(\)\.has(?:Only|All|Any)"
                   r"|affectedKeys|\.diff\(|\.matches\(|\.size\(\)")
OWNER = re.compile(r"request\.auth\.uid\s*==|==\s*request\.auth\.uid")
ROLE = re.compile(r"\.(?:role|roles|admin|isAdmin|plan)\b")
SECRETS = (r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", r'"type"\s*:\s*"service_account"')


# -- text helpers
def blank(text):
    # blank comments but keep offsets/newlines so line numbers stay exact
    return re.sub(r"(?<![:\w])//[^\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)

def norm(s):
    return re.sub(r"\s+", " ", s).strip()

def match_close(t, i):  # offset of the bracket closing t[i], or -1
    j = seg_end(t, i + 1, False, "")
    return j if j < len(t) and t[j] in ")]}" else -1


def seg_end(t, i, chain, stop=",;"):
    # end of the expression at t[i]; chain=True also stops at a newline unless the next line starts with "."
    d, q, j, n = 0, None, i, min(len(t), i + 4000)
    while j < n:
        ch = t[j]
        if q:
            if ch == "\\": j += 1
            elif ch == q: q = None
        elif ch in "'\"`": q = ch
        elif ch in "([{": d += 1
        elif ch in ")]}":
            d -= 1
            if d < 0: return j
        elif d == 0 and ch in stop: return j
        elif d == 0 and chain and ch == "\n":
            k = j + 1
            while k < n and t[k] in " \t\r\n": k += 1
            if t[k:k + 1] != "." and t[k:k + 2] != "?." and not t[i:j].rstrip().endswith("."): return j
        j += 1
    return j

def assigned(t, pos):
    # name the call is stored in, "" if the handle is discarded, None if returned/collected
    ls = t.rfind("\n", 0, pos) + 1
    head = t[ls:pos]
    if ls > 0 and re.fullmatch(r"\s*(?:\?\.|\.\.|\.)\s*", head):  # chain continues from the previous line
        ps = t.rfind("\n", 0, ls - 1) + 1
        head = t[ps:ls] + head
    if re.search(r"(?:\breturn|=>|\.add\()\s*(?:await\s+)?[\w.!?\s]*$", head): return None
    m = re.search(r"(\w+)\s*=\s*(?:await\s+)?[\w.!?\s]*$", head)
    return m.group(1) if m else ""

def released(t, name):
    n = re.escape(name)
    return bool(re.search(r"\b%s\s*[?!]?\.\s*(?:remove|cancel|unsubscribe)\s*\(|\b%s\s*\(\s*\)|\breturn\s+%s\b|=>\s*%s\b" % (n, n, n, n), t))


# -- findings
class Src:
    def __init__(s, rel, kind, raw):
        s.rel, s.kind, s.raw, s.ext = rel, kind, raw, os.path.splitext(rel)[1].lower()
        s.t, s.lines = blank(raw), raw.split("\n")
        s.nl = [m.start() for m in re.finditer("\n", raw)]

    def ln(s, pos):
        return bisect.bisect_left(s.nl, pos) + 1

class Findings:
    def __init__(s):
        s.items, s.seen = [], set()

    def add(s, rid, src, pos, sev=None, conf="high", snip=None, detail=""):
        n = src.ln(pos)
        if (rid, src.rel, n) in s.seen: return
        s.seen.add((rid, src.rel, n))
        r = RULES[rid]
        s.items.append({"rule_id": rid, "severity": sev or r[0], "category": "security" if "-SEC-" in rid else "cost",
                        "title": r[1] + (" - " + detail if detail else ""), "file": src.rel, "line": n,
                        "snippet": (src.lines[n - 1].strip() if snip is None else snip)[:200],
                        "confidence": conf, "fix_hint": r[2]})


# -- security: rules files
def check_rules(src, add):
    t = src.t
    fs, st = "cloud.firestore" in t, "firebase.storage" in t
    if not (fs or st): return
    funcs, stack, allows = {}, [], []
    for m in RULE_TOKENS.finditer(t):
        if m.group("p"): stack.append(("m", m.group("p"), m.end()))
        elif m.group("f"): stack.append(("f", m.group("f"), m.end()))
        elif m.group("ops"): allows.append((m, "".join(x[1] for x in stack if x[0] == "m")))
        elif m.group("o"): stack.append(("b", "", m.end()))
        elif stack:
            kind, name, begin = stack.pop()
            if kind == "f": funcs[name] = t[begin:m.start()]
    for m, path in allows:
        ops = {o.strip() for o in m.group("ops").split(",")}
        wr, dw = bool(ops & {"write", "create", "update", "delete"}), bool(ops & {"write", "create", "update"})
        pos, cn = m.start(), (None if m.group("c") is None else norm(m.group("c")))
        if cn == "false": continue  # explicit deny
        if cn is None or cn == "true":
            add("FB-SEC-001", pos, sev=None if wr else "HIGH", conf="high" if wr else "medium")
            continue
        one = re.fullmatch(r"(\w+)\(\)", cn)
        if one and one.group(1) in funcs:  # isSignedIn() -> its return expression
            cn = norm(re.sub(r"^return\s+|;$", "", funcs[one.group(1)].strip()))
        eff = cn
        for _ in range(2):  # condition + bodies of the helper functions it calls
            for n in set(re.findall(r"\b(\w+)\s*\(", eff)) & set(funcs): eff += " " + norm(funcs[n])
        if re.fullmatch(r"request\.time\s*<\s*timestamp\.date\([^)]*\)", cn):
            add("FB-SEC-002", pos)
            continue
        auth_only = re.fullmatch(r"request\.auth(?:\.uid)?\s*!=\s*null", cn)
        if auth_only: add("FB-SEC-003", pos, sev=None if wr else "MEDIUM", conf="high" if wr else "medium")
        if fs and dw and not auth_only and not VALID.search(eff) and not ROLE.search(eff):
            if OWNER.search(eff) and re.search(r"/(?:users|profiles|accounts|members)/\{[^}]*\}$", path):
                add("FB-SEC-005", pos, conf="medium")
            else:
                add("FB-SEC-004", pos, conf="medium")
        if st and dw:
            if "request.resource.size" not in eff: add("FB-SEC-006", pos)
            if "request.resource.contentType" not in eff: add("FB-SEC-007", pos)

def check_rtdb(src, add):
    for m in re.finditer(r'"\.(read|write)"\s*:\s*("[^"]*"|[^,\n}]+)', src.t):
        v, w = m.group(2).strip().strip('"').strip(), m.group(1) == "write"
        if v == "true": add("FB-SEC-001", m.start(), sev=None if w else "HIGH")
        elif re.fullmatch(r"now\s*<\s*\d+", v): add("FB-SEC-002", m.start())
        elif re.fullmatch(r"auth(?:\.uid)?\s*!=\s*null", v): add("FB-SEC-003", m.start(), sev=None if w else "MEDIUM")

def check_secrets(src, add):
    for rx in SECRETS:
        m = re.search(rx, src.t)
        if m:
            add("FB-SEC-008", m.start(), snip=m.group(0) + " [value redacted]")
            return


# -- source files (Dart / JS / TS / Swift / Kotlin / Java)
def check_code(src, add, facts):
    t, ext = src.t, src.ext

    def query(q, pos, live):
        if not (LIMIT.search(q) or AGG.search(q)):
            add("FB-COST-001" if live else "FB-COST-002", pos, conf="medium" if WHERE.search(q) else "high")
        wf = set(re.findall(r"\bwhere\w*\s*\(\s*['\"]([\w.]+)['\"]", q))
        of = set(re.findall(r"\b(?:orderBy|order)\s*\(\s*(?:by\s*:\s*)?['\"]([\w.]+)['\"]", q))
        if ((of and wf - of) or (len(wf) > 1 and RANGE.search(q))) and not all('"%s"' % f in facts["idx"] for f in wf | of):
            add("FB-COST-005", pos, conf="medium")

    def leak(pos, start):
        h = assigned(t, start)
        if h is not None and not (h and released(t, h)):
            add("FB-COST-003", pos, detail="handle never released" if h else "handle discarded")

    for m in re.finditer(r"\bcollection(?:Group)?\s*\(", t):  # builder chains: collection(..)...get()/snapshots()
        seg = t[m.start():seg_end(t, m.start(), True)]
        tm = TERM.search(seg)
        if not tm: continue
        q, name = seg[:tm.start()], tm.group(1)
        if re.findall(r"\b(doc|document|collection|collectionGroup)\s*\(", q)[-1] in ("doc", "document"): continue
        pos = m.start() + tm.start(1)
        query(q, pos, name in LIVE)
        if name in ("onSnapshot", "addSnapshotListener"): leak(pos, m.start())
        elif name == "snapshots":  # Dart: only a .listen() subscription can leak
            ce = match_close(t, m.start() + tm.end() - 1)
            lm = re.match(r"\s*\.\s*listen\s*\(", t[ce + 1:ce + 60]) if ce > 0 else None
            if lm: leak(ce + lm.end(), m.start())
    for m in re.finditer(r"(?<![.\w])(getDocs|onSnapshot)\s*\(", t):  # JS modular SDK
        o = m.end() - 1
        a = t[o + 1:seg_end(t, o + 1, False)].strip()
        if re.fullmatch(r"\w+", a):  # resolve `const q = query(...)`
            d = list(re.finditer(r"\b%s\s*=\s*" % a, t[:m.start()]))
            if d: a = t[d[-1].end():seg_end(t, d[-1].end(), True)]
        toks = re.findall(r"\b(doc|collection|collectionGroup)\s*\(", a)
        if not toks or toks[0] == "doc": continue
        query(a, m.start(1), m.group(1) == "onSnapshot")
        if m.group(1) == "onSnapshot": leak(m.start(1), m.start())
    for m in CLIENT_FILTER.finditer(t): add("FB-COST-004", m.start(), conf="medium")

    for m in LOOP.finditer(t):  # writes / download URLs inside loops
        i, c = m.end() - 1, t[m.end() - 1]
        if c == "(" and not m.group().startswith("."):  # for/while header: body is the following {...}
            j = match_close(t, i)
            k = j + 1
            while 0 < j and k < len(t) and t[k] in " \t\r\n": k += 1
            if j < 0 or t[k:k + 1] != "{": continue
            i, c = k, "{"
        j = match_close(t, i)
        if j < 0 or re.search(r"[Bb]atch|[Bb]ulkWriter|runTransaction", t[max(0, m.start() - 200):j]): continue
        w, g = WRITE.search(t[i:j]), re.search(r"getDownloadU[Rr][Ll]\(", t[i:j])
        if w: add("FB-COST-007", i + w.start())
        if g: add("FB-COST-008", i + g.start(), detail="getDownloadURL() per item")
    if ext == ".dart" and not facts["cached"] and re.search(r"FirebaseStorage|firebasestorage|getDownloadURL", t):
        m = re.search(r"\b(?:Image\.network|NetworkImage)\s*\(", t)
        if m: add("FB-COST-008", m.start(), conf="medium")
    if "torage" in t and "cachecontrol" not in t.lower():
        for m in UPLOAD.finditer(t): add("FB-COST-009", m.start())

    if ext in JS_EXT:  # Cloud Functions
        for m in TRIGGER.finditer(t):
            o = m.end() - 1
            j = match_close(t, o)
            body = t[o:j] if j > 0 else t[o:o + 1500]
            if LOOP_GUARD.search(body): continue
            w = re.search(r"\bafter\.ref\s*\.\s*(?:set|update)\s*\(", body)
            if not w:
                col = re.search(r"['\"`]([\w-]+)/\{", body)
                w = col and re.search(r"collection\(\s*['\"]%s['\"]\s*\)\s*\.\s*doc\s*%s\s*\.\s*(?:set|update)\s*\(" % (re.escape(col.group(1)), P), body)
            if w: add("FB-COST-006", o + w.start(), conf="high" if "after.ref" in body else "medium")
        if "firebase-functions" in t:
            for m in re.finditer(r"(?<!\w)(onCall|onRequest)\s*\(", t):
                o = m.end() - 1
                j = match_close(t, o)
                body = t[o:j] if j > 0 else t[o:o + 1500]
                if m.group(1) == "onCall":
                    if not re.search(r"\.auth\b|[{,]\s*auth\s*[,}:]", body): add("FB-SEC-009", m.start(1), detail="callable never reads auth")
                elif not re.search(r"(?i)verifyIdToken|authoriz|app.?check|api.?key|signature|secret|token", body):
                    add("FB-SEC-009", m.start(1), sev="MEDIUM", conf="medium", detail="HTTP endpoint without caller verification")


# -- driver
def kind_of(name, tests):
    low = name.lower()
    if low.endswith((".min.js", ".g.dart", ".freezed.dart", ".d.ts")) or low in ("package-lock.json", "yarn.lock"): return None
    if not tests and re.search(r"(?:\.test|\.spec|_test)\.\w+$", low): return None
    if low.endswith(".rules"): return "rules"
    if low.endswith(".json"): return "rtdb" if "rules" in low else "json"
    if low == "pubspec.yaml": return "pubspec"
    return "src" if os.path.splitext(low)[1] in SRC_EXT else None

def load(root, tests):
    srcs, skipped, errors = [], [], []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and (tests or x not in TEST_DIRS))
        for f in sorted(files):
            k, p = kind_of(f, tests), os.path.join(d, f)
            if not k: continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            try:
                if os.path.getsize(p) > (200000 if k == "json" else 1500000):
                    skipped.append(rel + " (too large)")
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    srcs.append(Src(rel, k, fh.read()))
            except OSError as e:
                errors.append("%s: %s" % (rel, e))
    return srcs, skipped, errors

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--min-severity", default="LOW", choices=SEVS)
    ap.add_argument("--include-tests", action="store_true")
    ap.add_argument("--compact", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        print(json.dumps({"error": "not a directory: " + a.path}))
        return 2
    srcs, skipped, errors = load(a.path, a.include_tests)
    facts = {"idx": "".join(s.raw for s in srcs if s.rel.endswith("firestore.indexes.json")),
             "cached": any("cached_network_image" in s.raw for s in srcs if s.kind in ("pubspec", "src"))}
    F = Findings()
    for s in srcs:
        add = lambda rid, pos, _s=s, **kw: F.add(rid, _s, pos, **kw)
        try:
            if s.kind == "rules": check_rules(s, add)
            elif s.kind == "rtdb": check_rtdb(s, add)
            elif s.kind == "src": check_code(s, add, facts)
            if s.kind in ("src", "json"): check_secrets(s, add)
        except Exception as e:  # one bad file must never abort the scan
            errors.append("%s: %s: %s" % (s.rel, type(e).__name__, e))
    keep = SEVS[:SEVS.index(a.min_severity) + 1]
    items = sorted((f for f in F.items if f["severity"] in keep), key=lambda f: (SEVS.index(f["severity"]), f["file"], f["line"], f["rule_id"]))
    counts = {s: sum(1 for f in items if f["severity"] == s) for s in SEVS}
    out = {"scanner": "firebase-cost-security-auditor", "version": "1.0.0", "target": a.path,
           "files_scanned": len(srcs), "risk_score": min(100, sum(WEIGHT[s] * n for s, n in counts.items())),
           "risk_formula": "min(100, 25*CRITICAL + 10*HIGH + 4*MEDIUM + 1*LOW)",
           "summary": dict(counts, total=len(items), security=sum(f["category"] == "security" for f in items),
                           cost=sum(f["category"] == "cost" for f in items)),
           "findings": items, "skipped": skipped, "errors": errors}
    print(json.dumps(out, indent=None if a.compact else 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
