// Package magiclink signs people in with emailed, single-use links and keeps
// them signed in with opaque session tokens.
//
// It owns everything about the mechanism: random tokens (only their SHA-256
// is stored), link expiry and single use, sessions, rate limits on link
// requests and verifications, and pruning of expired rows. Rate limits are
// held in memory, so the module is only safe to run as a single instance
// (see Limits). The app supplies
// policy through three hooks, each run inside the module's transaction:
//
//   - Allow decides who may be sent a link.
//   - Send queues the email (in the app's outbox, through the same tx).
//   - SignIn turns a verified email into the app's user ID, creating the
//     user or doing anything else that must happen atomically with sign-in.
//
// The module uses SQLite through database/sql and creates its own tables
// (prefixed magiclink_) in New.
package magiclink

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/tkightly/go-magic-links/internal/ratelimit"
)

var (
	// ErrInvalidLink means the link is unknown, expired or already used.
	ErrInvalidLink = errors.New("magiclink: link is invalid, expired or already used")
	// ErrWrongDevice means the link was sent with SendLinkBound and the
	// binding presented to VerifyBound is missing or wrong. The link is left
	// unused, so the browser that requested it can still sign in.
	ErrWrongDevice = errors.New("magiclink: link was requested from a different browser")
	// ErrUnauthorized means the session token is missing, unknown or expired.
	ErrUnauthorized = errors.New("magiclink: not signed in")
	// ErrInvalidEmail means the address is not a single plain address (for
	// example it holds a comma, a control character or a display name, or is
	// longer than 254 bytes). It depends only on the input, never on Allow,
	// so it reveals nothing about who may sign in.
	ErrInvalidEmail = errors.New("magiclink: invalid email address")
	// ErrRateLimited means the caller should wait before trying again. It is
	// returned whether or not the address may sign in, so it reveals nothing.
	ErrRateLimited = errors.New("magiclink: too many requests")
	// ErrNoClientIP means clientIP was empty or blank. It is a bug in the
	// caller, not user input: an empty IP would put every request in one
	// shared rate-limit bucket.
	ErrNoClientIP = errors.New("magiclink: clientIP is empty")
)

// Link is a sign-in link as the hooks see it.
type Link struct {
	// Email is trimmed and lower-cased.
	Email string
	// URL is the address to put in the email. Only set for Send. It contains
	// the raw token, so it is a sign-in credential until the link expires or
	// is used: never log it, and clear it from your outbox once the email is
	// delivered.
	URL       string
	ExpiresAt time.Time
	// State is whatever was passed to SendLink, JSON-encoded; nil if none.
	// It is not validated: if it was built from the requester's input, treat
	// it as untrusted (check it in Allow and SignIn, and never redirect to a
	// raw URL taken from it).
	// Use it to carry what should happen on sign-in (e.g. "join group 7").
	State json.RawMessage
}

// Session is a signed-in user.
type Session struct {
	// Token is the session token to hand to the browser. Only set by Verify.
	Token string
	// UserID is whatever SignIn returned for this user.
	UserID string
	Email  string
	// ExpiresAt is when the session ends if it is not used again: the
	// absolute SessionTTL deadline, or the idle deadline if that is sooner.
	ExpiresAt time.Time
}

// Config configures an Auth. DB, LinkURL, Send and SignIn are required.
type Config struct {
	// DB must be SQLite. Code inside the hooks must use only the tx it is
	// given: with a one-connection pool, touching DB there deadlocks.
	DB *sql.DB

	// LinkURL is the page that verifies links, e.g.
	// "https://app.example.com/auth/verify". The token is added as the
	// "token" query parameter. It must be https, because the link is a
	// bearer credential; plain http is accepted only for localhost, its
	// subdomains and loopback IP addresses, for development. The page must
	// not call Verify on GET (mail scanners prefetch links): it should render
	// a form that POSTs the token, send Referrer-Policy: no-referrer and keep
	// the token out of logs. See the README.
	LinkURL string

	// Allow reports whether a link may be sent. When it says no, the module
	// does the same work and rolls it back, so the response is identical.
	// Timing is only approximately equal: a commit costs slightly more than a
	// rollback (see the README's Timing section). An error is returned to the caller
	// unchanged. Nil allows everyone.
	//
	// Allow also runs again in Verify, so access revoked after a link was
	// sent stops that link working: Verify returns ErrInvalidLink and SignIn
	// is not called. Because it can run twice per sign-in, Allow should be a
	// pure check without side effects. In Verify the Link has Email, State
	// and ExpiresAt set, as for SignIn.
	Allow func(ctx context.Context, tx *sql.Tx, l Link) (bool, error)

	// Send queues the sign-in email. l.URL holds the raw token; whatever
	// stores it (an outbox row) holds a working credential, so clear it once
	// delivered and never log it. It must only write through tx (e.g. to
	// an outbox table), never deliver directly: the tx is rolled back when
	// Allow said no, or if anything later fails. Errors are returned to the
	// caller unchanged, whether or not the address was allowed.
	Send func(ctx context.Context, tx *sql.Tx, l Link) error

	// AfterSend, if set, runs once a queued email has been committed (never
	// for disallowed addresses), e.g. to wake the app's outbox worker. It runs
	// synchronously inside SendLink and only for allowed addresses, so it must
	// be non-blocking (a cheap signal, no I/O or waiting): a slow AfterSend
	// reveals which addresses are allowed.
	AfterSend func()

	// SignIn runs when a link is verified, and returns the ID of the user
	// the session belongs to, as an opaque string (an integer ID formatted
	// with strconv, a UUID, ...). It typically creates the user on first
	// sign-in.
	// Returning an error aborts sign-in and leaves the link unused; the
	// error is returned from Verify unchanged.
	SignIn func(ctx context.Context, tx *sql.Tx, l Link) (userID string, err error)

	// LinkTTL defaults to 15 minutes, SessionTTL to 30 days. SessionTTL is
	// an absolute limit: a session never outlives it, however much it is used.
	LinkTTL    time.Duration
	SessionTTL time.Duration

	// SessionIdleTTL, if positive, also ends a session that has not been
	// authenticated for this long (idle expiry), so a stolen or forgotten
	// session token goes stale. Each successful Authenticate extends the
	// idle deadline, up to SessionTTL. Zero (the default) disables idle
	// expiry. To limit write load, the last-use time is only updated once a
	// tenth of SessionIdleTTL has passed since the previous update, so the
	// idle deadline can lag by up to that much.
	SessionIdleTTL time.Duration

	Limits Limits

	// Now is the clock, for tests. Defaults to time.Now.
	Now func() time.Time
}

// Limits are in-memory sliding windows. They are per process: they reset
// when the process restarts, and every instance counts separately, so with N
// instances the effective limits are about N times these values. Run a
// single instance, or enforce limits again in a shared layer such as a
// reverse proxy. Zero values take the defaults. Client IPv6 addresses are
// counted per /64. Each window tracks at most 100,000 distinct keys; beyond
// that arbitrary keys are forgotten, so memory stays bounded.
type Limits struct {
	// LinksPerHour caps link emails across all addresses and IPs, to bound
	// sender-reputation damage from address-spraying. Requests over the cap
	// get ErrRateLimited whether or not the address is allowed. Set it to a
	// negative number to disable. Note that a flood can use up the cap and
	// so delay genuine sign-ins; it trades availability for reputation.
	LinksPerHour int // default 300

	LinksPerIPPerHour int // default 10
	// LinksPerEmailPer15Min and LinksPerEmailPerDay count requests for one
	// address from one IP, so someone else asking for an address can't use
	// up its owner's allowance.
	LinksPerEmailPer15Min int // default 3
	LinksPerEmailPerDay   int // default 10
	// LinksPerEmailTotalPerDay counts requests for one address from every
	// IP, to bound mail sent to it by a client with many IPs. It is a
	// backstop and should be well above the per-IP limits, because anyone
	// who reaches it blocks the address's owner too.
	LinksPerEmailTotalPerDay int // default 10 × LinksPerEmailPerDay
	VerifiesPerIPPerHour     int // default max(30, 3 × LinksPerIPPerHour)
}

// Auth signs people in. It is safe for concurrent use.
type Auth struct {
	cfg Config

	linksGlobal      *ratelimit.Limiter
	linksPerIP       *ratelimit.Limiter
	linksPerEmail    *ratelimit.Limiter
	linksPerEmailDay *ratelimit.Limiter
	linksPerEmailAll *ratelimit.Limiter
	verifiesPerIP    *ratelimit.Limiter
}

// New checks cfg and creates or upgrades the module's tables.
func New(ctx context.Context, cfg Config) (*Auth, error) {
	if cfg.DB == nil || cfg.Send == nil || cfg.SignIn == nil {
		return nil, errors.New("magiclink: DB, Send and SignIn are required")
	}
	if err := checkLinkURL(cfg.LinkURL); err != nil {
		return nil, err
	}
	if cfg.LinkTTL <= 0 {
		cfg.LinkTTL = 15 * time.Minute
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 30 * 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	l := &cfg.Limits
	if l.LinksPerHour == 0 {
		l.LinksPerHour = 300
	}
	l.LinksPerIPPerHour = orDefault(l.LinksPerIPPerHour, 10)
	l.LinksPerEmailPer15Min = orDefault(l.LinksPerEmailPer15Min, 3)
	l.LinksPerEmailPerDay = orDefault(l.LinksPerEmailPerDay, 10)
	l.LinksPerEmailTotalPerDay = orDefault(l.LinksPerEmailTotalPerDay, 10*l.LinksPerEmailPerDay)
	l.VerifiesPerIPPerHour = orDefault(l.VerifiesPerIPPerHour, max(30, 3*l.LinksPerIPPerHour))

	if err := migrate(ctx, cfg.DB); err != nil {
		return nil, fmt.Errorf("magiclink: migrate tables: %w", err)
	}
	a := &Auth{
		cfg:              cfg,
		linksPerIP:       ratelimit.New(l.LinksPerIPPerHour, time.Hour).WithClock(cfg.Now),
		linksPerEmail:    ratelimit.New(l.LinksPerEmailPer15Min, 15*time.Minute).WithClock(cfg.Now),
		linksPerEmailDay: ratelimit.New(l.LinksPerEmailPerDay, 24*time.Hour).WithClock(cfg.Now),
		linksPerEmailAll: ratelimit.New(l.LinksPerEmailTotalPerDay, 24*time.Hour).WithClock(cfg.Now),
		verifiesPerIP:    ratelimit.New(l.VerifiesPerIPPerHour, time.Hour).WithClock(cfg.Now),
	}
	if l.LinksPerHour > 0 {
		a.linksGlobal = ratelimit.New(l.LinksPerHour, time.Hour).WithClock(cfg.Now)
	}
	return a, nil
}

// SendLink emails a sign-in link to email, if Allow permits. It returns
// ErrInvalidEmail, before any hook runs, unless email is a single plain
// address. It returns nil when Allow says no, so callers can always answer "if that address can sign
// in, we've sent a link". state, if not nil, is JSON-encoded and handed back
// to the hooks as Link.State.
//
// clientIP is the rate-limit key and the trust boundary for the per-IP
// limits: derive it from your real proxy chain (see the README), never from
// a client-controlled header. An empty clientIP returns ErrNoClientIP.
//
// The link works in any browser that opens it, so an attacker can request a
// link for their own address and trick a victim into opening it (login
// CSRF): the victim ends up signed in as the attacker. Apps that cannot
// accept that should use SendLinkBound instead.
func (a *Auth) SendLink(ctx context.Context, email, clientIP string, state any) error {
	_, err := a.sendLink(ctx, email, clientIP, state, false)
	return err
}

// SendLinkBound is SendLink with the link bound to the requesting browser,
// which defends against login CSRF. It returns a binding secret that the
// app must store in the requesting browser, as an HttpOnly, SameSite=Lax
// cookie, in the same response that says "check your email". The link
// then signs in only when its holder also presents that secret to
// VerifyBound; a link opened in another browser (or by a victim of the
// attack above) gets ErrWrongDevice. Only a hash of the binding is stored.
//
// A binding is returned even when Allow says no, so the response is the same
// either way. Apps should offer a fallback for people who open the link on
// another device, such as a page asking them to open it where they signed in.
func (a *Auth) SendLinkBound(ctx context.Context, email, clientIP string, state any) (binding string, err error) {
	return a.sendLink(ctx, email, clientIP, state, true)
}

func (a *Auth) sendLink(ctx context.Context, email, clientIP string, state any, bind bool) (string, error) {
	if strings.TrimSpace(clientIP) == "" {
		return "", ErrNoClientIP
	}
	email = normalizeEmail(email)
	if email == "" {
		return "", errors.New("magiclink: email is empty")
	}
	if !validEmail(email) {
		return "", ErrInvalidEmail
	}
	clientIP = limiterIP(clientIP)
	var stateJSON json.RawMessage
	if state != nil {
		b, err := json.Marshal(state)
		if err != nil {
			return "", fmt.Errorf("magiclink: encode state: %w", err)
		}
		stateJSON = b
	}
	// Check and record every limit together, so a refused request doesn't
	// use up the others and concurrent requests can't overshoot any limit.
	// Limits apply whether or not the address is allowed. The per-address
	// limits are keyed by address and IP, so other people's requests can't
	// lock the address's owner out; the per-address total is a backstop.
	// The global cap, when enabled, always comes first so locks are taken in
	// a consistent order.
	pair := email + "\x00" + clientIP
	checks := make([]ratelimit.Check, 0, 5)
	if a.linksGlobal != nil {
		checks = append(checks, ratelimit.Check{Limiter: a.linksGlobal, Key: ""})
	}
	checks = append(checks,
		ratelimit.Check{Limiter: a.linksPerIP, Key: clientIP},
		ratelimit.Check{Limiter: a.linksPerEmail, Key: pair},
		ratelimit.Check{Limiter: a.linksPerEmailDay, Key: pair},
		ratelimit.Check{Limiter: a.linksPerEmailAll, Key: email},
	)
	if !ratelimit.AllowAll(checks...) {
		return "", ErrRateLimited
	}

	token := newToken()
	var binding string
	var bindingHash any
	if bind {
		binding = newToken()
		bindingHash = hashToken(binding)
	}
	now := a.cfg.Now()
	link := Link{
		Email:     email,
		URL:       a.linkURL(token),
		ExpiresAt: now.Add(a.cfg.LinkTTL),
		State:     stateJSON,
	}
	err := a.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM magiclink_links WHERE expires_at <= ?`, now.Unix()); err != nil {
			return err
		}
		allowed := true
		if a.cfg.Allow != nil {
			hookLink := link
			hookLink.URL = ""
			var err error
			if allowed, err = a.cfg.Allow(ctx, tx, hookLink); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO magiclink_links (token_hash, email, state, expires_at, binding_hash) VALUES (?, ?, ?, ?, ?)`,
			hashToken(token), email, nullable(stateJSON), link.ExpiresAt.Unix(), bindingHash); err != nil {
			return err
		}
		if err := a.cfg.Send(ctx, tx, link); err != nil {
			return err
		}
		if !allowed {
			return errDiscard
		}
		return nil
	})
	if errors.Is(err, errDiscard) {
		return binding, nil
	}
	if err != nil {
		return "", err
	}
	if a.cfg.AfterSend != nil {
		a.cfg.AfterSend()
	}
	return binding, nil
}

// Verify consumes a link's token and starts a session. It re-runs Allow, and
// returns ErrInvalidLink if the address is no longer allowed. Every other
// outstanding link for the same address is revoked too. The Link is returned
// too, so the caller can act on its State (e.g. choose where to redirect).
// clientIP is the rate-limit key, with the same requirements as for
// SendLink; an empty one returns ErrNoClientIP.
//
// Call it only from a POST handler, never from the GET that the emailed link
// opens: mail scanners fetch links and would use up the single-use token.
// A link sent with SendLinkBound is refused here with ErrWrongDevice; use
// VerifyBound for those.
func (a *Auth) Verify(ctx context.Context, token, clientIP string) (Session, Link, error) {
	return a.VerifyBound(ctx, token, "", clientIP)
}

// VerifyBound is Verify for links sent with SendLinkBound: binding is the
// secret SendLinkBound returned, as read back from the requesting browser's
// cookie. A missing or wrong binding gives ErrWrongDevice and leaves the
// link unused. Links sent with SendLink ignore the binding.
func (a *Auth) VerifyBound(ctx context.Context, token, binding, clientIP string) (Session, Link, error) {
	if strings.TrimSpace(clientIP) == "" {
		return Session{}, Link{}, ErrNoClientIP
	}
	if !plausibleToken(token) {
		return Session{}, Link{}, ErrInvalidLink
	}
	if !a.verifiesPerIP.Allow(limiterIP(clientIP)) {
		return Session{}, Link{}, ErrRateLimited
	}
	var (
		sess Session
		link Link
	)
	err := a.inTx(ctx, func(tx *sql.Tx) error {
		now := a.cfg.Now()
		var (
			state   sql.NullString
			expires int64
			bound   []byte
		)
		// Single use: deleting is the claim. If anything below fails, the
		// rollback restores the link.
		err := tx.QueryRowContext(ctx, `
			DELETE FROM magiclink_links WHERE token_hash = ? AND expires_at > ?
			RETURNING email, state, expires_at, binding_hash`,
			hashToken(token), now.Unix()).Scan(&link.Email, &state, &expires, &bound)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidLink
		}
		if err != nil {
			return err
		}
		if bound != nil {
			// Returning an error rolls the delete back, so the link survives.
			if h := hashToken(binding); subtle.ConstantTimeCompare(h, bound) != 1 {
				return ErrWrongDevice
			}
		}
		link.ExpiresAt = time.Unix(expires, 0)
		if state.Valid {
			link.State = json.RawMessage(state.String)
		}

		// Access may have been revoked since the link was sent. Rolling back
		// leaves the link to expire; it can never sign anyone in.
		if a.cfg.Allow != nil {
			allowed, err := a.cfg.Allow(ctx, tx, link)
			if err != nil {
				return err
			}
			if !allowed {
				return ErrInvalidLink
			}
		}

		userID, err := a.cfg.SignIn(ctx, tx, link)
		if err != nil {
			return err
		}
		if userID == "" {
			return errors.New("magiclink: SignIn returned an empty user ID")
		}

		// Revoke the address's other outstanding links, so a successful
		// sign-in leaves none live. Same tx: a failure restores them.
		if _, err := tx.ExecContext(ctx, `DELETE FROM magiclink_links WHERE email = ?`, link.Email); err != nil {
			return err
		}

		idle := int64(a.cfg.SessionIdleTTL / time.Second)
		if _, err := tx.ExecContext(ctx, `DELETE FROM magiclink_sessions WHERE expires_at <= ? OR (? > 0 AND last_seen_at + ? <= ?)`,
			now.Unix(), idle, idle, now.Unix()); err != nil {
			return err
		}
		sess = Session{
			Token:     newToken(),
			UserID:    userID,
			Email:     link.Email,
			ExpiresAt: now.Add(a.cfg.SessionTTL),
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO magiclink_sessions (token_hash, user_id, email, created_at, expires_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			hashToken(sess.Token), userID, link.Email, now.Unix(), sess.ExpiresAt.Unix(), now.Unix())
		if idleEnd := now.Add(a.cfg.SessionIdleTTL); a.cfg.SessionIdleTTL > 0 && idleEnd.Before(sess.ExpiresAt) {
			sess.ExpiresAt = idleEnd
		}
		return err
	})
	if err != nil {
		return Session{}, Link{}, err
	}
	return sess, link, nil
}

// Authenticate returns the session a token belongs to, or ErrUnauthorized.
// The returned Session's Token is the one passed in.
func (a *Auth) Authenticate(ctx context.Context, token string) (Session, error) {
	if !plausibleToken(token) {
		return Session{}, ErrUnauthorized
	}
	s := Session{Token: token}
	now := a.cfg.Now()
	idle := a.cfg.SessionIdleTTL
	var expires, lastSeen int64
	err := a.cfg.DB.QueryRowContext(ctx, `
		SELECT user_id, email, expires_at, last_seen_at FROM magiclink_sessions
		WHERE token_hash = ? AND expires_at > ?`,
		hashToken(token), now.Unix()).Scan(&s.UserID, &s.Email, &expires, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrUnauthorized
	}
	if err != nil {
		return Session{}, err
	}
	s.ExpiresAt = time.Unix(expires, 0)
	if idle > 0 {
		seen := time.Unix(lastSeen, 0)
		if !seen.Add(idle).After(now) {
			// Idle too long: end it for good rather than leave it to linger.
			if _, err := a.cfg.DB.ExecContext(ctx, `DELETE FROM magiclink_sessions WHERE token_hash = ?`, hashToken(token)); err != nil {
				return Session{}, err
			}
			return Session{}, ErrUnauthorized
		}
		if now.Sub(seen) >= idle/10 {
			if _, err := a.cfg.DB.ExecContext(ctx, `UPDATE magiclink_sessions SET last_seen_at = ? WHERE token_hash = ?`, now.Unix(), hashToken(token)); err != nil {
				return Session{}, err
			}
			seen = now
		}
		if idleEnd := seen.Add(idle); idleEnd.Before(s.ExpiresAt) {
			s.ExpiresAt = idleEnd
		}
	}
	return s, nil
}

// SignOut ends one session. Unknown tokens are ignored.
func (a *Auth) SignOut(ctx context.Context, token string) error {
	if !plausibleToken(token) {
		return nil
	}
	_, err := a.cfg.DB.ExecContext(ctx, `DELETE FROM magiclink_sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// SignOutUser ends every session of a user, e.g. when their access is
// revoked.
func (a *Auth) SignOutUser(ctx context.Context, userID string) error {
	_, err := a.cfg.DB.ExecContext(ctx, `DELETE FROM magiclink_sessions WHERE user_id = ?`, userID)
	return err
}

// --- internals -----------------------------------------------------------

// errDiscard rolls a transaction back without reporting a failure.
var errDiscard = errors.New("discard")

func (a *Auth) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := a.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// checkLinkURL requires an absolute https URL, or http for loopback hosts.
func checkLinkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("magiclink: LinkURL must be an absolute URL, got %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("magiclink: LinkURL must use https (http is allowed only for localhost), got %q", raw)
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func (a *Auth) linkURL(token string) string {
	u, _ := url.Parse(a.cfg.LinkURL) // checked in New
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// tokenLen is the length of a base64url-encoded 32-byte token.
const tokenLen = 43

// newToken returns a 256-bit random token, base64url-encoded.
func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails; panics internally if the OS can't supply randomness
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is stored in place of a token, so a leaked database can't be
// used to sign in.
func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// plausibleToken rejects input that can't be a token without touching the
// database.
func plausibleToken(t string) bool { return len(t) == tokenLen }

// maxIPKeyLen caps keys for clientIP strings that don't parse as an address.
const maxIPKeyLen = 64

// limiterIP turns clientIP into a rate-limit key. IPv6 addresses collapse to
// their /64, since one subscriber typically controls a whole /64 and could
// otherwise rotate through 2^64 keys; IPv4-mapped IPv6 becomes plain IPv4.
// Anything that isn't an address is truncated.
func limiterIP(s string) string {
	s = strings.TrimSpace(s)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		if len(s) > maxIPKeyLen {
			s = s[:maxIPKeyLen]
		}
		return s
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func normalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// maxEmailLen is the longest valid address (RFC 5321 path limit).
const maxEmailLen = 254

// validEmail reports whether e is exactly one bare addr-spec. Hooks and
// mailers can then treat it as a single recipient: no list, display name,
// comment or header-breaking control character gets through.
func validEmail(e string) bool {
	if len(e) > maxEmailLen {
		return false
	}
	for _, r := range e {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == ',' || r == ';' || r == '<' || r == '>' {
			return false
		}
	}
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e
}

func nullable(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}

func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}
