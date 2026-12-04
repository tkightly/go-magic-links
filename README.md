# go-magic-links

Passwordless sign-in for Go apps on SQLite: emailed single-use links plus
opaque session tokens. Used by `timer` and `secret-gift-exchange`.

```go
import magiclink "github.com/tkightly/go-magic-links"
```

## Usage

```go
auth, err := magiclink.New(ctx, magiclink.Config{
	DB:      db,                                   // *sql.DB (SQLite)
	LinkURL: "https://app.example.com/auth/verify", // must be https (http only for localhost); ?token=… is added

	// Who may be sent a link. Nil allows everyone.
	Allow: func(ctx context.Context, tx *sql.Tx, l magiclink.Link) (bool, error) {
		return allowlist[l.Email], nil
	},
	// Queue the email through tx (an outbox), never send directly. l.URL holds
	// the raw token: the worker must clear it once the email is delivered.
	Send: func(ctx context.Context, tx *sql.Tx, l magiclink.Link) error {
		return enqueue(ctx, tx, l.Email, "magic_link", l.URL, l.ExpiresAt)
	},
	// Wake the outbox worker once the email is committed. Must not block.
	AfterSend: worker.Wake,
	// Map a verified email to your user ID (create the user on first sign-in).
	SignIn: func(ctx context.Context, tx *sql.Tx, l magiclink.Link) (string, error) {
		return upsertUser(ctx, tx, l.Email)
	},
})

// POST /auth/link — always answer the same way, whether or not the address may sign in.
err = auth.SendLink(ctx, email, clientIP, nil)

// POST /auth/verify (never on GET; see "Handling the link safely")
session, link, err := auth.Verify(ctx, token, clientIP)  // session.Token goes in a cookie

// Every authenticated request
session, err := auth.Authenticate(ctx, token)            // session.UserID, session.Email

auth.SignOut(ctx, token)          // one session
auth.SignOutUser(ctx, userID)     // all of a user's sessions, e.g. access revoked
```

### Keeping the token out of your database

The module stores only token hashes, but `Link.URL` contains the raw token.
Whatever `Send` writes (typically an outbox row) is a plaintext sign-in
credential until the link expires (15 minutes by default) or is used.

- Clear or delete the URL from the outbox row as soon as the email has been
  delivered (`UPDATE outbox SET url = NULL, sent = 1 WHERE id = ?`), or store
  the rendered email only until it is sent.
- Never log `Link.URL`, whether in `Send`, the outbox worker, the mailer or
  a request log. Treat it like a password.
- A database copy, backup or snapshot taken while a link is still live (or
  while an undelivered email is still queued) can be used to sign in.

Errors: `ErrInvalidLink`, `ErrInvalidEmail`, `ErrWrongDevice`, `ErrUnauthorized`,
`ErrRateLimited` and `ErrNoClientIP`. Errors from your hooks come back
unchanged, so `errors.Is` works on your own error values.

### The `clientIP` you pass is a trust boundary

The per-IP limits are only as good as the `clientIP` string you give
`SendLink` and `Verify`. The module cannot check it. Get it wrong and:

- **Empty, or one shared value** (a proxy's own address, an unset header):
  every visitor shares one bucket, so 10 junk requests an hour block all
  sign-ins. An empty or blank `clientIP` is rejected with `ErrNoClientIP`,
  but a shared non-empty value cannot be detected.
- **A client-controlled value** (a naively trusted `X-Forwarded-For`): an
  attacker picks a new IP for each request and bypasses the per-IP limits.
  The per-address limits still apply.

Derive the address from the proxy chain you actually run behind, and ignore
forwarding headers on requests that did not come through it. Behind
Cloudflare, use `CF-Connecting-IP`, and only when the request really came
from Cloudflare (restrict the origin to Cloudflare's address ranges). Behind
another proxy, take the entry that proxy appended, counting from the right
of `X-Forwarded-For`, not the leftmost. With no proxy, use the host part of
`r.RemoteAddr`. The limiter also assumes an outer layer, such as Cloudflare
WAF rules, that rate-limits before requests reach the app; each consuming
app has to provide it.

### Login CSRF and device binding

A plain link works in whatever browser opens it. An attacker can request a
link for their own address and trick a victim into opening it, and the victim
is then signed in as the attacker (login CSRF), so anything they enter goes
into the attacker's account. If that matters for your app, bind the link to
the browser that asked for it:

```go
// POST /auth/link
binding, err := auth.SendLinkBound(ctx, email, clientIP, nil)
// Set binding in an HttpOnly, Secure, SameSite=Lax cookie in the response.

// GET/POST /auth/verify
session, link, err := auth.VerifyBound(ctx, token, bindingCookie, clientIP)
if errors.Is(err, magiclink.ErrWrongDevice) {
	// Tell the user to open the link in the browser they signed in from.
}
```

A wrong or missing binding gives `ErrWrongDevice` and leaves the link
unused, so the right browser can still use it. Only a hash of the binding is
stored, and one is returned even for addresses `Allow` rejects. `SendLink` and
`Verify` stay unbound (and `Verify` refuses bound links). The trade-off is
that people who open the email on another device need a fallback, such as
asking them to request a new link there.

### Carrying intent through a link

`SendLink`'s last argument is optional state. It is stored with the link as
JSON, handed to every hook as `Link.State` and returned from `Verify`. That
is how a "join this group" link works:

```go
auth.SendLink(ctx, email, ip, joinState{GroupID: 7, Name: "Amy"})

// in SignIn: if l.State != nil, unmarshal it and add the user to the group.
// After Verify: use link.State to choose where to redirect.
```

If `SignIn` returns an error (say registration has closed), the transaction
rolls back and the link stays unused.

#### State is untrusted if you build it from a request

The module stores `state` on the server and never puts it in the emailed URL,
so the person who clicks the link can't alter it. But it does no validation:
whatever your handler passes to `SendLink` is handed back unchanged. If any of
it comes from the request that asked for the link (a `?next=` parameter, a
group ID from a form), the *requester* chose it, and that is not necessarily
the person who clicks. An attacker can ask for a link to a victim's address
with a state of their choosing.

Treat such values as untrusted, and check them in `Allow` (before the email is
queued) and again in `SignIn` and after `Verify`. In particular, never
redirect to a URL taken straight from `State`: that is an open redirect.
Store a target path and validate it:

```go
type linkState struct {
	Next string `json:"next"` // from the request: untrusted
}

// safeNext allows only same-site paths such as "/groups/7".
func safeNext(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil ||
		!strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.ContainsAny(next, "\\\r\n") {
		return "/"
	}
	return next
}

// POST /auth/link
auth.SendLink(ctx, email, ip, linkState{Next: safeNext(r.FormValue("next"))})

// POST /auth/verify
session, link, err := auth.Verify(ctx, token, ip)
var st linkState
_ = json.Unmarshal(link.State, &st) // tolerate empty state
http.Redirect(w, r, safeNext(st.Next), http.StatusSeeOther) // validate again
```

Better still, keep the request out of it: store an ID or an enum (`"join"`,
group 7) and map it to a path in your own code.

### Handling the link safely

The token travels in the emailed URL's query string (`?token=…`), and a link
is single use, so the page at `LinkURL` needs care. This module has no HTTP
layer, so none of this is enforced for you:

- **Never call `Verify` on a GET.** Mail scanners (Microsoft Safe Links,
  Mimecast and the like) and link-preview bots fetch URLs in emails, and a
  GET that verifies would use up the token before the person clicks. Have
  the GET render a page with a button that POSTs the token to a verify
  endpoint, and call `Verify` only from that POST. Scanners don't submit
  forms. Put the token in a hidden form field, not in the POST's URL.
- **Send `Referrer-Policy: no-referrer`** on that page (and add
  `<meta name="referrer" content="no-referrer">`), so the token isn't
  passed in a `Referer` header to any third-party resource or link on it.
  Load no third-party scripts or images there.
- **Keep the token out of logs.** Access logs, reverse proxies, APM and
  error trackers record request URLs, so strip or redact the `token` query
  parameter from them for the verify path. Don't log the POST body either.
  Also send `Cache-Control: no-store` on the page.
- After a successful `Verify`, set the session cookie and redirect to a page
  without the token in its URL.

```go
// GET /auth/verify: show a button, never consume the token.
func verifyPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	// html/template escapes the token.
	page.Execute(w, r.URL.Query().Get("token")) // <form method="post" action="/auth/verify"><input type="hidden" name="token" value="{{.}}"><button>Sign in</button></form>
}

// POST /auth/verify: the only place Verify is called.
func verifySubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	session, link, err := auth.Verify(r.Context(), r.PostFormValue("token"), clientIP(r))
	// ... on success set the cookie from session.Token, then
	// http.Redirect(w, r, dest, http.StatusSeeOther)
}
```

## What your app must do

The module has no HTTP layer, so these are the integrating app's job:

- **Session cookie flags.** Put `session.Token` in a cookie set `HttpOnly`,
  `Secure` and `SameSite=Lax` (or `Strict`), with `Path=/` and an expiry no
  later than `session.ExpiresAt`. The token is a bearer credential: anyone
  holding it is signed in, so never log it or put it in a URL or in
  JavaScript-readable storage. The module doesn't set cookies and can't check
  this for you.
- **CSRF protection.** Authenticating by cookie makes every state-changing
  endpoint (`/auth/link`, `/auth/verify`, sign-out, and all your own POST,
  PUT, PATCH and DELETE handlers) a CSRF target. Use `SameSite` plus a
  CSRF token or an `Origin`/`Sec-Fetch-Site` check, and never change state on
  GET. The module doesn't do this. The emailed link is the one GET that
  must not call `Verify`; see [Handling the link safely](#handling-the-link-safely).
- **Don't return raw errors to clients.** Only `ErrInvalidLink`,
  `ErrUnauthorized`, `ErrRateLimited`, `ErrInvalidEmail` and `ErrWrongDevice`
  are safe to translate into a response. Any other error from `SendLink`, `Verify`, `Authenticate` and the
  rest may be a database error (SQL text, table names, file paths) or
  whatever your own `Allow`, `Send` or `SignIn` hooks returned, unchanged.
  Log it and answer with a generic 500.

## Design

The package is built as a *deep module*, in the sense used in *A Philosophy
of Software Design*: a small interface (five methods, three errors and one
config struct) in front of a lot of behaviour that callers no longer need to
know about.

**What it hides** (both apps used to implement each of these themselves):

| Concern | Detail callers no longer see |
|---|---|
| Tokens | 256-bit random, base64url. Only SHA-256 hashes are stored in the module's own tables, so they can't be used to sign in. The raw token also appears in `Link.URL`; if your outbox keeps it, that copy is a credential (see above). |
| Malformed input | Wrong-length tokens are rejected before any database query or rate-limit hit. |
| Single use | Claiming a link deletes it in the same transaction that creates the session. |
| Expiry | Links (15 min) and sessions (30 days, absolute) can be configured. Setting `SessionIdleTTL` also ends sessions unused for that long; each `Authenticate` extends the idle deadline, never past the absolute one. Off by default. Session tokens are not rotated on use. |
| Housekeeping | Expired links and sessions are pruned as part of normal calls, so there is no `Cleanup` to schedule. |
| Rate limits | In memory, per process (see [Requirements](#requirements)). A global cap per hour (default 300, `Limits.LinksPerHour`, negative disables) plus per IP, per address and IP pair (per 15 min and per day) and per address across all IPs (a high daily backstop) on link requests, and per IP on verifications. Per-address limits are keyed by IP too, so someone else requesting a known address can't use up its owner's allowance. All link limits are checked and recorded together under one lock, so a refused request doesn't use up the others and concurrent requests can't overshoot a limit. IPv6 clients are counted per /64, and each limiter holds at most 100,000 keys (arbitrary keys are evicted beyond that), so memory stays bounded. |
| Not revealing who can sign in | For a disallowed address the module does the same work (insert, `Send`) and then rolls back. The response and any `Send` error are the same either way, and limits apply to every address alike. Timing is only approximately equal: see [Timing](#timing). |
| Revoked access | `Allow` runs again in `Verify`, so a link sent before access was revoked stops working (`ErrInvalidLink`) rather than waiting out its 15 minutes. |
| Email normalisation | Addresses are trimmed and lower-cased before any hook sees them. `SendLink` returns `ErrInvalidEmail` (before `Allow` or `Send` run) unless the address is a single plain `local@domain` of at most 254 bytes: no commas, whitespace, control characters or display names. |
| Schema | Its own `magiclink_links` and `magiclink_sessions` tables, created and upgraded by `New`; its version is kept in its own `magiclink_schema` table, never the app's. |

**What stays with the app** is policy that really differs between apps,
passed in through hooks rather than options:

- **`Allow`**: runs when a link is requested and again when it is verified,
  so keep it a side-effect-free check. timer checks an allowlist. secret-gift-exchange allows
  organisers and people it already knows, plus anyone holding a join link.
- **`Send`**: each app has its own outbox, templates and daily email budget.
- **`SignIn`**: each app owns its `users` table. timer creates default
  settings for new users; secret-gift-exchange also adds the person to an
  exchange.

The hooks run inside the module's transaction and receive its `*sql.Tx`, so
user creation, joining and email queueing commit or roll back together with
the link and the session. Hooks must only use that `tx`: the apps run a
one-connection pool, so touching `DB` inside a hook would deadlock.

**Choices that keep the interface small:**

- The module never sees the user table. `SignIn` returns the user's ID as
  an opaque string (an integer formatted with `strconv`, a UUID, ...), which
  is stored on the session and handed back by `Authenticate`. That avoids a
  second query per request without the module owning users, whatever their
  IDs look like.
- It has no HTTP layer. The two apps' JSON shapes, error bodies and
  client-IP rules differ, and an HTTP adapter would mostly be options. The
  HTTP handlers that remain in each app are about ten lines each.
- Rate limits are inside the module, not left to callers, because the
  ordering rules that prevent leaks are easy to get wrong. The only cost is
  passing a `clientIP` string, which you must derive safely (see above).
- There is no "re-check access on every request" option. timer does that in
  three lines with `SignOutUser`. secret-gift-exchange doesn't need it.

### Timing

`SendLink` does not make allowed and disallowed addresses take exactly the
same time. An allowed address commits its transaction and a disallowed one
rolls back, which is cheaper. In a local measurement the median gap was
17-40 µs; it will be larger where a commit pays the full fsync cost (e.g.
Linux). Network jitter and the rate limits make this impractical to exploit
over the network, but it is a small side channel, not an absence of one.

`AfterSend` is a much bigger one, because it runs synchronously inside
`SendLink`, and only for allowed addresses. **It must be non-blocking**: do
no I/O or waiting in it, only a cheap signal such as a non-blocking channel
send or `sync.Cond` broadcast. Do real work (sending the email) in your own
worker goroutine. The same goes for the app's `Send` hook, which runs for
every address but whose cost should not depend on `Allow`'s answer.

## Requirements

- SQLite through `database/sql`; tested with `modernc.org/sqlite`. The SQL
  uses `STRICT` tables and `RETURNING`.
- **Run a single instance.** Rate limits are held in process memory, not in
  the database. They reset whenever the process restarts, and each instance
  keeps its own counters, so running N instances behind a load balancer
  allows roughly N times the configured limits (and an attacker who can
  trigger restarts gets a fresh budget each time). The links and sessions
  themselves live in the database and are safe to share; only the limits are
  per-process. If you must run several instances, enforce the limits again at
  a shared layer (reverse proxy, API gateway or WAF) keyed on client IP and,
  for link requests, on the email address. A shared or pluggable limiter is
  not provided yet.

## Releases

Versions follow semver and are released by
[release-please](https://github.com/googleapis/release-please) from
[Conventional Commits](https://www.conventionalcommits.org/): `fix:` bumps the
patch and `feat:` the minor (breaking changes too, until 1.0.0). Merging the
release PR it keeps open tags `vX.Y.Z` and publishes the GitHub release.
