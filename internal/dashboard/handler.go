package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/InfraSecID/yara-registry-scanner/internal/auth"
	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
	"github.com/InfraSecID/yara-registry-scanner/internal/store"
	"github.com/InfraSecID/yara-registry-scanner/internal/webhook"
	"golang.org/x/crypto/bcrypt"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,63}$`)

type Handler struct {
	db        *store.Store
	auth      *auth.Service
	queue     *webhook.Handler
	allowlist map[string]bool
}

func New(db *store.Store, authService *auth.Service, queue *webhook.Handler, registries []string) (*Handler, error) {
	allowed := make(map[string]bool, len(registries))
	for _, host := range registries {
		host = strings.TrimSpace(strings.ToLower(host))
		if host == "" {
			continue
		}
		named, err := reference.ParseNormalizedNamed(host + "/check:latest")
		if err != nil || reference.Domain(named) != host {
			return nil, fmt.Errorf("invalid registry allowlist entry %q", host)
		}
		allowed[host] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("REGISTRY_ALLOWLIST must include at least one registry")
	}
	return &Handler{db: db, auth: authService, queue: queue, allowlist: allowed}, nil
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", h.loginPage)
	mux.HandleFunc("POST /login", h.login)
	if h.auth.OIDCEnabled() {
		mux.HandleFunc("GET /auth/oidc", h.auth.OIDCStart)
		mux.HandleFunc("GET /auth/oidc/callback", h.auth.OIDCCallback)
	}
	mux.Handle("GET /{$}", h.auth.RequireRoles("admin", "operator", "viewer")(http.HandlerFunc(h.home)))
	mux.Handle("POST /scans", h.auth.RequireRoles("admin", "operator")(http.HandlerFunc(h.createScan)))
	mux.Handle("GET /scans/{id}", h.auth.RequireRoles("admin", "operator", "viewer")(http.HandlerFunc(h.scanDetail)))
	mux.Handle("GET /scans/{id}/report", h.auth.RequireRoles("admin", "operator", "viewer")(http.HandlerFunc(h.report)))
	mux.Handle("POST /logout", h.auth.RequireRoles("admin", "operator", "viewer")(http.HandlerFunc(h.logout)))
	mux.Handle("GET /users", h.auth.RequireRoles("admin")(http.HandlerFunc(h.usersPage)))
	mux.Handle("POST /users", h.auth.RequireRoles("admin")(http.HandlerFunc(h.createUser)))
	mux.Handle("POST /users/{id}/role", h.auth.RequireRoles("admin")(http.HandlerFunc(h.updateRole)))
	mux.Handle("POST /users/{id}/disable", h.auth.RequireRoles("admin")(http.HandlerFunc(h.disableUser)))
	mux.Handle("POST /users/{id}/password", h.auth.RequireRoles("admin")(http.HandlerFunc(h.resetPassword)))
}

type pageData struct {
	User       store.User
	CSRF       string
	Scans      []store.Scan
	Scan       store.Scan
	Users      []publicUser
	Error      string
	Success    string
	OIDC       bool
	Allowlist  []string
	CanScan    bool
	ReportKind string
}

type publicUser struct {
	ID        int64
	Username  string
	Email     string
	Role      string
	Disabled  bool
	CreatedAt time.Time
}

var pages = template.Must(template.New("pages").Funcs(template.FuncMap{"lower": strings.ToLower}).Parse(`
{{define "login"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · YARA Registry Scanner</title><style>{{template "style"}}</style></head><body><main class="card narrow"><h1>YARA Registry Scanner</h1>{{if .Error}}<p class="error">{{.Error}}</p>{{end}}<form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required autofocus></label><label>Password<input type="password" name="password" autocomplete="current-password" required></label><button>Sign in</button></form>{{if .OIDC}}<p class="muted">or</p><a class="button secondary" href="/auth/oidc">Sign in with SSO</a>{{end}}</main></body></html>{{end}}
{{define "home"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security dashboard</title><style>{{template "style"}}</style></head><body><header><a class="brand" href="/">YARA Registry Scanner</a><nav><span>{{.User.Username}} · {{.User.Role}}</span>{{if eq .User.Role "admin"}}<a href="/users">Users</a>{{end}}<form method="post" action="/logout" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link">Sign out</button></form></nav></header><main><h1>Security dashboard</h1>{{if .Error}}<p class="error">{{.Error}}</p>{{end}}{{if .Success}}<p class="success">{{.Success}}</p>{{end}}{{if .CanScan}}<section class="card"><h2>Start image scan</h2><form method="post" action="/scans"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Image reference<input name="image" placeholder="registry:5000/team/app:1.2.3" required maxlength="512"></label><p class="muted">Allowed registries: {{range .Allowlist}}<code>{{.}}</code> {{end}}</p><button>Queue scan</button></form></section>{{end}}<section><h2>Scan history</h2>{{if .Scans}}<div class="table-wrap"><table><thead><tr><th>Image</th><th>Status</th><th>Verdict</th><th>Requested by</th><th>Created</th></tr></thead><tbody>{{range .Scans}}<tr><td><a href="/scans/{{.ID}}">{{.Image}}</a></td><td><span class="badge {{.Status}}">{{.Status}}</span></td><td>{{if .Result}}{{.Result.Verdict}}{{else}}—{{end}}</td><td>{{.RequestedBy}}</td><td>{{.CreatedAt.Format "2006-01-02 15:04 UTC"}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="muted">No scans yet.</p>{{end}}</section></main></body></html>{{end}}
{{define "detail"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Scan {{.Scan.ID}}</title><style>{{template "style"}}</style></head><body><header><a class="brand" href="/">YARA Registry Scanner</a><nav><a href="/">History</a><span>{{.User.Username}} · {{.User.Role}}</span><form method="post" action="/logout" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link">Sign out</button></form></nav></header><main><p><a href="/">← Scan history</a></p><h1>Scan report</h1><p><strong>Image:</strong> <code>{{.Scan.Image}}</code></p><p><strong>Status:</strong> {{.Scan.Status}} {{if .Scan.Result}} · <strong>Verdict:</strong> {{.Scan.Result.Verdict}}{{end}}</p>{{if .Scan.Error}}<p class="error">{{.Scan.Error}}</p>{{end}}{{if .Scan.Result}}<p class="downloads">Download: <a href="/scans/{{.Scan.ID}}/report?format=html">HTML</a> · <a href="/scans/{{.Scan.ID}}/report?format=json">JSON</a> · <a href="/scans/{{.Scan.ID}}/report?format=sarif">SARIF</a></p><div class="stats"><div><strong>{{.Scan.Result.TotalMatches}}</strong><span>YARA matches</span></div><div><strong>{{len .Scan.Result.Findings}}</strong><span>Security findings</span></div><div><strong>{{.Scan.Result.FilesScanned}}</strong><span>Files scanned</span></div></div><h2>Security findings</h2>{{if .Scan.Result.Findings}}<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Type</th><th>ID</th><th>Finding</th><th>Target</th><th>Package</th><th>Fixed version</th></tr></thead><tbody>{{range .Scan.Result.Findings}}<tr><td><span class="severity {{.Severity | lower}}">{{.Severity}}</span></td><td>{{.Kind}}</td><td>{{if .PrimaryURL}}<a href="{{.PrimaryURL}}" rel="noreferrer">{{.ID}}</a>{{else}}{{.ID}}{{end}}</td><td>{{.Title}}</td><td><code>{{.Target}}{{if .Line}}:{{.Line}}{{end}}</code></td><td>{{.Package}} {{.InstalledVersion}}</td><td>{{.FixedVersion}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="success">No security findings detected.</p>{{end}}<h2>YARA matches</h2>{{if .Scan.Result.Matches}}<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Description</th></tr></thead><tbody>{{range .Scan.Result.Matches}}<tr><td>{{.Severity}}</td><td>{{.Rule}}</td><td><code>{{.File}}</code></td><td>{{.Description}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="success">No YARA matches detected.</p>{{end}}{{end}}</main></body></html>{{end}}
{{define "users"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>User management</title><style>{{template "style"}}</style></head><body><header><a class="brand" href="/">YARA Registry Scanner</a><nav><a href="/">Dashboard</a><span>{{.User.Username}} · admin</span><form method="post" action="/logout" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link">Sign out</button></form></nav></header><main><h1>User management</h1>{{if .Error}}<p class="error">{{.Error}}</p>{{end}}{{if .Success}}<p class="success">{{.Success}}</p>{{end}}<section class="card"><h2>Create local account</h2><form method="post" action="/users"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Username<input name="username" required minlength="3" maxlength="64"></label><label>Email (optional)<input type="email" name="email"></label><label>Temporary password<input type="password" name="password" required minlength="16" autocomplete="new-password"></label><label>Role<select name="role"><option value="viewer">viewer</option><option value="operator">operator</option><option value="admin">admin</option></select></label><button>Create account</button></form></section><section><h2>Accounts</h2><div class="table-wrap"><table><thead><tr><th>Username</th><th>Email</th><th>Role</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody>{{range .Users}}<tr><td>{{.Username}}</td><td>{{.Email}}</td><td>{{.Role}}</td><td>{{if .Disabled}}disabled{{else}}active{{end}}</td><td>{{.CreatedAt.Format "2006-01-02"}}</td><td><form method="post" action="/users/{{.ID}}/role" class="inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><select name="role"><option value="viewer" {{if eq .Role "viewer"}}selected{{end}}>viewer</option><option value="operator" {{if eq .Role "operator"}}selected{{end}}>operator</option><option value="admin" {{if eq .Role "admin"}}selected{{end}}>admin</option></select><button class="secondary">Save role</button></form> <form method="post" action="/users/{{.ID}}/disable" class="inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="secondary">{{if .Disabled}}Enable{{else}}Disable{{end}}</button></form><form method="post" action="/users/{{.ID}}/password"><input type="hidden" name="csrf" value="{{$.CSRF}}"><label>Reset password<input type="password" name="password" minlength="16" maxlength="72" required></label><button class="secondary">Set password</button></form></td></tr>{{end}}</tbody></table></div></section></main></body></html>{{end}}
{{define "report"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Scan report {{.Scan.ID}}</title><style>{{template "style"}}</style></head><body><main><h1>Security scan report</h1><p><strong>Image:</strong> {{.Scan.Image}}</p><p><strong>Verdict:</strong> {{.Scan.Result.Verdict}}</p><h2>Security findings</h2>{{if .Scan.Result.Findings}}<table><thead><tr><th>Severity</th><th>Type</th><th>ID</th><th>Title</th><th>Target</th><th>Package</th><th>Installed</th><th>Fixed</th></tr></thead><tbody>{{range .Scan.Result.Findings}}<tr><td>{{.Severity}}</td><td>{{.Kind}}</td><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.Target}}{{if .Line}}:{{.Line}}{{end}}</td><td>{{.Package}}</td><td>{{.InstalledVersion}}</td><td>{{.FixedVersion}}</td></tr>{{end}}</tbody></table>{{else}}<p>No security findings detected.</p>{{end}}<h2>YARA matches</h2><ul>{{range .Scan.Result.Matches}}<li>{{.Severity}} · {{.Rule}} · {{.File}}</li>{{else}}<li>No YARA matches detected.</li>{{end}}</ul></main></body></html>{{end}}
{{define "style"}}:root{color-scheme:light dark;font:16px system-ui,sans-serif}*{box-sizing:border-box}body{margin:0;background:#101827;color:#e5edf8}header{display:flex;justify-content:space-between;align-items:center;padding:1rem max(1rem,calc((100vw - 1200px)/2));background:#182438;border-bottom:1px solid #31425e}nav{display:flex;align-items:center;gap:1rem}a{color:#7dc4ff}a.brand{font-weight:700;color:#fff;text-decoration:none}main{max-width:1200px;margin:2rem auto;padding:0 1rem}.card{background:#182438;border:1px solid #31425e;border-radius:12px;padding:1.25rem;margin:1.5rem 0}.narrow{max-width:440px;margin:10vh auto}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;margin:1rem 0}th,td{text-align:left;padding:.7rem;border-bottom:1px solid #31425e;vertical-align:top}label{display:block;margin:.8rem 0}input,select{display:block;width:100%;max-width:500px;padding:.7rem;margin-top:.35rem;border:1px solid #526580;border-radius:6px;background:#101827;color:inherit}button,.button{display:inline-block;padding:.65rem 1rem;border:0;border-radius:6px;background:#1675c1;color:white;font:inherit;cursor:pointer;text-decoration:none}.secondary{background:#40516d}.inline{display:inline}.link{padding:0;background:none;color:#7dc4ff}.muted{color:#a7b5ca}.error{color:#ff9696}.success{color:#82e0aa}.badge,.severity{font-weight:700}.severity.critical,.severity.high{color:#ff7777}.severity.medium{color:#ffc266}.severity.low{color:#8ed8a8}.stats{display:flex;gap:1rem;flex-wrap:wrap}.stats div{padding:1rem 1.5rem;background:#182438;border-radius:10px}.stats strong,.stats span{display:block}.stats strong{font-size:1.5rem}.downloads{padding:1rem;background:#182438}@media(max-width:650px){header{align-items:flex-start;gap:.7rem;flex-direction:column}nav{flex-wrap:wrap}.table-wrap{font-size:.9rem}}@media print{body{background:white;color:black}header,.downloads{display:none}main{max-width:none}}
{{end}}
`))

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := h.auth.Session(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.render(w, "login", pageData{OIDC: h.auth.OIDCEnabled()})
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if !auth.LoginCSRFValid(r) {
		http.Error(w, "invalid request origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	user, err := h.auth.Login(r.Context(), r.RemoteAddr, r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		h.render(w, "login", pageData{Error: "Invalid username or password.", OIDC: h.auth.OIDCEnabled()})
		return
	}
	if err := h.auth.SetSession(w, r, user.ID); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if err := h.auth.ClearSession(w, r); err != nil {
		http.Error(w, "could not end session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	scans, err := h.db.ListScans(r.Context(), 100, 0)
	if err != nil {
		http.Error(w, "could not load scan history", http.StatusInternalServerError)
		return
	}
	session, err := h.auth.Session(r)
	if err != nil {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	allowlist := make([]string, 0, len(h.allowlist))
	for host := range h.allowlist {
		allowlist = append(allowlist, host)
	}
	h.render(w, "home", pageData{
		User: user, CSRF: session.CSRFToken, Scans: scans, Allowlist: allowlist,
		CanScan: user.Role == "admin" || user.Role == "operator",
	})
}

func (h *Handler) createScan(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	image, err := h.allowedImage(r.FormValue("image"))
	if err != nil {
		h.homeWithMessage(w, r, err.Error(), "")
		return
	}
	user, _ := auth.UserFromContext(r.Context())
	id, err := h.queue.SubmitImage(image, user.Username)
	if err != nil {
		if errors.Is(err, webhook.ErrQueueFull) {
			h.homeWithMessage(w, r, "Scanner queue is full; try again shortly.", "")
		} else {
			slog.Error("could not queue dashboard scan", "user", user.Username, "error", err)
			h.homeWithMessage(w, r, "Could not queue scan; check server logs.", "")
		}
		return
	}
	h.audit(r.Context(), user.Username, "scan.queued", id)
	http.Redirect(w, r, "/scans/"+id, http.StatusSeeOther)
}

func (h *Handler) scanDetail(w http.ResponseWriter, r *http.Request) {
	scan, err := h.db.ScanByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "could not load scan", http.StatusInternalServerError)
		return
	}
	user, _ := auth.UserFromContext(r.Context())
	session, err := h.auth.Session(r)
	if err != nil {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	h.render(w, "detail", pageData{User: user, CSRF: session.CSRFToken, Scan: scan})
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	scan, err := h.db.ScanByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "could not load scan report", http.StatusInternalServerError)
		return
	}
	if scan.Result == nil {
		http.Error(w, "scan report is not ready", http.StatusConflict)
		return
	}
	filename := "scan-" + scan.ID
	switch r.URL.Query().Get("format") {
	case "json":
		data, err := json.MarshalIndent(scan.Result, "", "  ")
		if err != nil {
			http.Error(w, "could not encode JSON report", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.json"`)
		if _, err := w.Write(append(data, '\n')); err != nil {
			slog.Error("could not write JSON report", "scan_id", scan.ID, "error", err)
			return
		}
	case "sarif":
		data, err := toSARIF(scan.Result)
		if err != nil {
			http.Error(w, "could not create SARIF report", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/sarif+json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.sarif`)
		if _, err := w.Write(data); err != nil {
			slog.Error("could not write SARIF report", "scan_id", scan.ID, "error", err)
			return
		}
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.html"`)
		h.render(w, "report", pageData{Scan: scan})
	default:
		http.Error(w, "format must be html, json, or sarif", http.StatusBadRequest)
	}
	user, _ := auth.UserFromContext(r.Context())
	h.audit(r.Context(), user.Username, "report.downloaded", scan.ID)
}

func (h *Handler) usersPage(w http.ResponseWriter, r *http.Request) {
	users, err := h.db.ListUsers(r.Context())
	if err != nil {
		http.Error(w, "could not load accounts", http.StatusInternalServerError)
		return
	}
	session, err := h.auth.Session(r)
	if err != nil {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	data := make([]publicUser, 0, len(users))
	for _, user := range users {
		data = append(data, publicUser{ID: user.ID, Username: user.Username, Email: user.Email, Role: user.Role, Disabled: user.Disabled, CreatedAt: user.CreatedAt})
	}
	current, _ := auth.UserFromContext(r.Context())
	h.render(w, "users", pageData{User: current, CSRF: session.CSRFToken, Users: data, Success: r.URL.Query().Get("ok")})
}

func (h *Handler) createUser(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	username, email, role, password := strings.TrimSpace(r.FormValue("username")), strings.TrimSpace(r.FormValue("email")), r.FormValue("role"), r.FormValue("password")
	if !usernamePattern.MatchString(username) || len(password) < 16 || len(password) > 72 || !validRole(role) {
		http.Error(w, "username must be 3-64 valid characters, password at least 16 characters, and role valid", http.StatusBadRequest)
		return
	}
	if email != "" {
		if _, err := mail.ParseAddress(email); err != nil {
			http.Error(w, "invalid email address", http.StatusBadRequest)
			return
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "could not secure password", http.StatusInternalServerError)
		return
	}
	actor, _ := auth.UserFromContext(r.Context())
	if _, err := h.db.CreateUser(r.Context(), username, email, role, string(hash), ""); errors.Is(err, store.ErrConflict) {
		http.Error(w, "could not create account (username may already exist)", http.StatusConflict)
		return
	} else if err != nil {
		slog.Error("could not create account", "username", username, "error", err)
		http.Error(w, "could not create account", http.StatusInternalServerError)
		return
	}
	h.audit(r.Context(), actor.Username, "user.created", username)
	http.Redirect(w, r, "/users?ok=Account+created", http.StatusSeeOther)
}

func (h *Handler) updateRole(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !validRole(r.FormValue("role")) {
		http.Error(w, "invalid user or role", http.StatusBadRequest)
		return
	}
	target, err := h.db.UserByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "could not load account", http.StatusInternalServerError)
		}
		return
	}
	if target.Role == "admin" && r.FormValue("role") != "admin" {
		count, err := h.db.ActiveAdminCount(r.Context())
		if err != nil {
			http.Error(w, "could not verify administrator accounts", http.StatusInternalServerError)
			return
		}
		if count <= 1 {
			http.Error(w, "cannot remove the last active administrator", http.StatusConflict)
			return
		}
	}
	if err := h.db.SetUserRole(r.Context(), id, r.FormValue("role")); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			http.Error(w, "cannot remove the last active administrator", http.StatusConflict)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "could not update role", http.StatusInternalServerError)
		return
	}
	actor, _ := auth.UserFromContext(r.Context())
	h.audit(r.Context(), actor.Username, "user.role_changed", target.Username+":"+r.FormValue("role"))
	http.Redirect(w, r, "/users?ok=Role+updated", http.StatusSeeOther)
}

func (h *Handler) disableUser(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid user", http.StatusBadRequest)
		return
	}
	target, err := h.db.UserByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "could not load account", http.StatusInternalServerError)
		}
		return
	}
	actor, _ := auth.UserFromContext(r.Context())
	if target.ID == actor.ID {
		http.Error(w, "cannot disable your own account", http.StatusConflict)
		return
	}
	if !target.Disabled && target.Role == "admin" {
		count, err := h.db.ActiveAdminCount(r.Context())
		if err != nil {
			http.Error(w, "could not verify administrator accounts", http.StatusInternalServerError)
			return
		}
		if count <= 1 {
			http.Error(w, "cannot disable the last active administrator", http.StatusConflict)
			return
		}
	}
	if err := h.db.SetUserDisabled(r.Context(), id, !target.Disabled); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			http.Error(w, "cannot disable the last active administrator", http.StatusConflict)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "could not update account", http.StatusInternalServerError)
		return
	}
	h.audit(r.Context(), actor.Username, "user.status_changed", target.Username)
	http.Redirect(w, r, "/users?ok=Account+updated", http.StatusSeeOther)
}

func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !h.auth.CSRFValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	password := r.FormValue("password")
	if err != nil || len(password) < 16 || len(password) > 72 {
		http.Error(w, "password must be 16-72 characters and user ID must be valid", http.StatusBadRequest)
		return
	}
	target, err := h.db.UserByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "could not load account", http.StatusInternalServerError)
		}
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "could not secure password", http.StatusInternalServerError)
		return
	}
	if err := h.db.SetPasswordHash(r.Context(), id, string(hash)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		slog.Error("could not reset account password", "username", target.Username, "error", err)
		http.Error(w, "could not reset password", http.StatusInternalServerError)
		return
	}
	actor, _ := auth.UserFromContext(r.Context())
	h.audit(r.Context(), actor.Username, "user.password_reset", target.Username)
	http.Redirect(w, r, "/users?ok=Password+updated", http.StatusSeeOther)
}

func (h *Handler) allowedImage(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" || len(input) > 512 || strings.ContainsAny(input, "\r\n\t ") {
		return "", errors.New("enter a valid image reference")
	}
	named, err := reference.ParseNormalizedNamed(input)
	if err != nil {
		return "", errors.New("invalid image reference")
	}
	domain := strings.ToLower(reference.Domain(named))
	if !h.allowlist[domain] {
		return "", errors.New("image registry is not in the configured allowlist")
	}
	if _, hasTag := named.(reference.Tagged); !hasTag {
		if _, hasDigest := named.(reference.Digested); !hasDigest {
			named, err = reference.WithTag(named, "latest")
			if err != nil {
				return "", errors.New("invalid image reference")
			}
		}
	}
	return named.String(), nil
}

func (h *Handler) homeWithMessage(w http.ResponseWriter, r *http.Request, message, success string) {
	user, _ := auth.UserFromContext(r.Context())
	session, err := h.auth.Session(r)
	if err != nil {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	scans, err := h.db.ListScans(r.Context(), 100, 0)
	if err != nil {
		http.Error(w, "could not load scan history", http.StatusInternalServerError)
		return
	}
	allowlist := make([]string, 0, len(h.allowlist))
	for host := range h.allowlist {
		allowlist = append(allowlist, host)
	}
	h.render(w, "home", pageData{User: user, CSRF: session.CSRFToken, Scans: scans, Error: message, Success: success,
		Allowlist: allowlist, CanScan: user.Role == "admin" || user.Role == "operator"})
}

func (h *Handler) render(w http.ResponseWriter, name string, data pageData) {
	var content bytes.Buffer
	if err := pages.ExecuteTemplate(&content, name, data); err != nil {
		slog.Error("could not render dashboard page", "template", name, "error", err)
		http.Error(w, "could not render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := content.WriteTo(w); err != nil {
		slog.Error("could not write dashboard page", "template", name, "error", err)
	}
}

func (h *Handler) audit(ctx context.Context, actor, action, target string) {
	if err := h.db.AddAuditEvent(ctx, actor, action, target); err != nil {
		slog.Error("could not write audit event", "actor", actor, "action", action, "error", err)
	}
}

func validRole(role string) bool { return role == "admin" || role == "operator" || role == "viewer" }

type sarifReport struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	} `json:"runs"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine,omitempty"`
			} `json:"region,omitempty"`
		} `json:"physicalLocation"`
	} `json:"locations,omitempty"`
}

func toSARIF(result *scanner.ScanResult) ([]byte, error) {
	var report sarifReport
	report.Version = "2.1.0"
	report.Schema = "https://json.schemastore.org/sarif-2.1.0.json"
	report.Runs = make([]struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	}, 1)
	report.Runs[0].Tool.Driver.Name = "YARA Registry Scanner"
	for _, finding := range result.Findings {
		item := sarifResult{RuleID: finding.ID, Level: sarifLevel(finding.Severity)}
		item.Message.Text = finding.Title
		location := struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
				Region struct {
					StartLine int `json:"startLine,omitempty"`
				} `json:"region,omitempty"`
			} `json:"physicalLocation"`
		}{}
		location.PhysicalLocation.ArtifactLocation.URI = finding.Target
		if finding.Line > 0 {
			location.PhysicalLocation.Region.StartLine = finding.Line
		}
		item.Locations = append(item.Locations, location)
		report.Runs[0].Results = append(report.Runs[0].Results, item)
	}
	for _, match := range result.Matches {
		item := sarifResult{RuleID: match.Rule, Level: sarifLevel(match.Severity)}
		item.Message.Text = match.Description
		location := struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
				Region struct {
					StartLine int `json:"startLine,omitempty"`
				} `json:"region,omitempty"`
			} `json:"physicalLocation"`
		}{}
		location.PhysicalLocation.ArtifactLocation.URI = match.File
		item.Locations = append(item.Locations, location)
		report.Runs[0].Results = append(report.Runs[0].Results, item)
	}
	return json.MarshalIndent(report, "", "  ")
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
}

var _ = context.Background
