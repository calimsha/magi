
# Code Audit Next.js & React Server Components — Safe Local Proof, per Advisory Family

Scope/ROE and severity caveats: see `code-audit-methodology`.

Step 4 of the advisory triage in `references/next-rsc-advisory-triage.md`, which holds the
facts to extract (step 1), the advisory families (step 2), the reachability decisions (step 3) and the traps,
matrix and completion (step 5). These checks are for a local build, used where the spine calls for one.

## Scope

- Building the tree at its locked version and running it as shipped
- The local request pair, with its controls, per advisory family

## Step 4 — Safe local proof, per family

Build the tree at its **locked** version and run it as shipped (`next build && next start`, or the project's
Docker build), with a seeded protected page and a seeded user.

**Middleware header bypass (CVE-2025-29927, version-gated).** The header value is the middleware's module name,
repeated to the recursion bound in recent versions:

```bash
U=http://localhost:3000/dashboard
curl -sS -o /dev/null -w 'control      %{http_code} %{redirect_url}\n' "$U"          # expect 307 -> /login
for V in 'middleware:middleware:middleware:middleware:middleware' \
         'src/middleware:src/middleware:src/middleware:src/middleware:src/middleware' \
         'middleware' 'pages/_middleware'; do                                         # recent / src layout / 12.2-13.x / <12.2
  curl -sS -o /dev/null -w "$V %{http_code}\n" -H "x-middleware-subrequest: $V" "$U"
done
```

- **Positive control:** the same build with the unprotected route returning 200 (the probe reaches the app);
  the log of the middleware showing it ran for the control request and not for the bypass request.
- **Negative control:** a build at the fixed version ignores the header (still 307), and an unauthenticated
  request without the header is refused. Acceptance of the bypass request on the vulnerable build, with both
  controls, is the proof. Impact: which protected data the page returns to an anonymous caller.

**Other middleware rows.** Build the request from the advisory's own description of the URL variant against the
local build, and compare with the protected-path control; the route listing printed by `next build` gives the
variants that exist (`/_next/data/<buildId>/…json`, App Router transport variants). If the build needs a
feature (i18n with a single locale, Turbopack), set it in a scratch copy and mark the proof `stand-in`.

**RSC RCE and follow-ups.** No payload is authored here. The verdict is the version/router fact. If a public
proof of concept is wanted, the `cve` helper fetches it into quarantine and vets it (`skill="cve-research"`);
it is run only against the **local** build, only after reading what it executes (a fixed harmless marker, no
network, no deletion), with the fixed-version build as the negative control. A mere "the server returned
an error" is not a proof.

**Server Functions.** For a function you suspect lacks its own check: POST to its action with no session and
with a low-privilege session (the page's own request, replayed from a local browser trace), expect refusal;
the authorized caller is the positive control. Echoing arguments back (the source-exposure precondition) is
checked by reading the function, not by exploiting it.

## Next steps

- The traps, secrets, matrix row and the completion criterion for the whole triage → `references/next-rsc-advisory-triage.md`, step 5
- Server Action CSRF → `references/session-csrf-review.md`; cache-key leakage → `references/concurrency-races.md`
- Version matrix and incomplete-fix hunting from the diff → `references/patch-diff-version-matrix.md`
- Node sink catalogue → `skill_ref('code-audit-languages', 'lang-node-ts')`; advisory currency → the handler's `cve` helper (`skill="cve-research"`)
