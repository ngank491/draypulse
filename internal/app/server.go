package app

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"draypulse/docs"
)

//go:embed web
var webFS embed.FS

const cookieName = "np_session"
const sessionTTL = 7 * 24 * time.Hour

type Server struct {
	cfg      *Config
	st       *Store
	box      *Box
	hub      *Hub
	n        *Notifier
	audit    *Auditor
	settings *SettingsStore
	lim      *limiter
	pwSem    chan struct{} // bounds concurrent PBKDF2 work

	setupMu   sync.Mutex
	setupCode string
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/setup", s.setupStatus)
	mux.HandleFunc("POST /api/setup", s.setup)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)

	user := func(p string, h func(http.ResponseWriter, *http.Request, *User)) {
		mux.HandleFunc(p, s.authed(false, h))
	}
	admin := func(p string, h func(http.ResponseWriter, *http.Request, *User)) {
		mux.HandleFunc(p, s.authed(true, h))
	}

	user("GET /api/me", s.me)
	user("POST /api/me/password", s.changePassword)
	user("GET /api/overview", s.overview)
	user("GET /api/routers/{id}", s.routerDetail)
	user("GET /api/routers/{id}/history", s.history)
	user("GET /api/events", s.events)
	user("GET /api/help", s.help)
	user("GET /api/routers/{id}/audits", s.listAudits)
	user("GET /api/audits/{aid}", s.getAudit)
	admin("POST /api/admin/routers/{id}/audit", s.startAudit)
	admin("DELETE /api/admin/audits/{aid}", s.deleteAudit)
	admin("POST /api/admin/ai/providers", s.saveProvider)
	admin("DELETE /api/admin/ai/providers/{pid}", s.deleteProvider)
	admin("PUT /api/admin/ai/default", s.setDefaultProvider)
	admin("POST /api/admin/ai/models", s.listProviderModels)

	admin("GET /api/admin/routers", s.adminRouters)
	admin("POST /api/admin/routers", s.saveRouter)
	admin("PUT /api/admin/routers/{id}", s.saveRouter)
	admin("DELETE /api/admin/routers/{id}", s.deleteRouter)
	user("GET /api/routers/{id}/blocks", s.listBlocks)
	admin("POST /api/admin/routers/{id}/blocks", s.blockClient)
	admin("DELETE /api/admin/routers/{id}/blocks/{ip}", s.unblockClient)
	admin("DELETE /api/admin/routers/{id}/devices/{mac}", s.unblockDevice)
	admin("POST /api/admin/routers/{id}/blocks/unblock-all", s.unblockAll)
	admin("POST /api/admin/routers/{id}/blocks/resume", s.resumeAutoBlock)
	admin("POST /api/admin/routers/{id}/suggestions/{mac}", s.acceptSuggestion)
	admin("DELETE /api/admin/routers/{id}/suggestions/{mac}", s.dismissSuggestion)
	user("GET /api/routers/{id}/syslog", s.syslogStatus)
	user("GET /api/routers/{id}/flows", s.routerFlows)
	admin("POST /api/admin/routers/{id}/cli", s.runCLI)
	admin("GET /api/admin/routers/{id}/ssh-key", s.sshKey)
	admin("POST /api/admin/routers/{id}/ssh-key", s.acceptSSHKey)
	admin("GET /api/admin/dhcp-scan", s.dhcpScanLast)
	admin("POST /api/admin/dhcp-scan", s.dhcpScanNow)
	admin("POST /api/admin/routers/{id}/syslog-source", s.addSyslogSource)
	admin("DELETE /api/admin/routers/{id}/syslog-source/{ip}", s.removeSyslogSource)
	admin("POST /api/admin/routers/test", s.testRouter)
	admin("POST /api/admin/routers/{id}/monitors", s.saveMonitor)
	admin("PUT /api/admin/monitors/{mid}", s.saveMonitor)
	admin("DELETE /api/admin/monitors/{mid}", s.deleteMonitor)
	admin("PUT /api/admin/routers/{id}/layout", s.saveLayout)
	admin("GET /api/admin/users", s.listUsers)
	admin("POST /api/admin/users", s.saveUser)
	admin("PUT /api/admin/users/{uid}", s.saveUser)
	admin("DELETE /api/admin/users/{uid}", s.deleteUser)
	admin("GET /api/admin/settings", s.getSettings)
	admin("PUT /api/admin/settings", s.putSettings)
	admin("POST /api/admin/settings/test", s.testChannel)
	admin("PUT /api/admin/routers/{id}/clients/{mac}/name", s.setClientName)
	admin("GET /api/admin/backup", s.backup)
	admin("POST /api/admin/update-check", s.updateCheck)

	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServerFS(sub)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			errJSON(w, 404, "không có API này")
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	return s.wrap(mux)
}

func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Printf("panic %s %s: %v", r.Method, r.URL.Path, v)
				errJSON(w, 500, "lỗi nội bộ")
			}
		}()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				// Custom header cannot be sent cross-site without a CORS preflight we never allow.
				if r.Header.Get("X-Requested-With") != "draypulse" {
					errJSON(w, 403, "yêu cầu không hợp lệ (thiếu header chống CSRF)")
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		errJSON(w, 400, "dữ liệu gửi lên không hợp lệ")
		return false
	}
	return true
}

func pathID(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n
}

func serverErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		errJSON(w, 404, "không tìm thấy")
		return
	}
	log.Printf("lỗi: %v", err)
	errJSON(w, 500, "lỗi máy chủ, xem log")
}

// clientIP: behind the reverse proxy, the address the proxy itself saw, which
// it appends last. Everything before it was sent by the browser and can be
// made up (to get around the login limit, for example).
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		xf := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		last := strings.TrimSpace(xf[len(xf)-1])
		if h, _, err := net.SplitHostPort(last); err == nil {
			last = h // some proxies add the port
		}
		if ip := net.ParseIP(strings.Trim(last, "[]")); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

// routerOp is the context for changing a router's firewall. A change stopped
// halfway is worse than a slow one, so it does not end with the request (the
// browser closed the page), and the answer may take longer than the server's
// usual write timeout.
func routerOp(w http.ResponseWriter, r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d + 90*time.Second)) // + undoing a failed block
	return context.WithTimeout(context.WithoutCancel(r.Context()), d)
}

// ---------- login rate limiting ----------

type limiter struct {
	mu sync.Mutex
	m  map[string]*limEntry
}

type limEntry struct {
	fails int
	busy  int // attempts let through whose result is not known yet
	until time.Time
	last  time.Time
}

func newLimiter() *limiter { return &limiter{m: map[string]*limEntry{}} }

const (
	limUser = 5  // wrong passwords for one name from one address
	limAddr = 50 // wrong passwords from one address, whatever the name
	limBusy = 10 // logins of one address checked or queued at the same time
)

type limResult int

const (
	limFailed limResult = iota
	limOK               // right password: forget the failures
	limVoid             // not a guess: count nothing
)

// begin asks for one attempt; every attempt let through (0) must be ended with
// done. Attempts still being checked count like failed ones, so sending many
// at once gives no more guesses than sending them one by one.
func (l *limiter) begin(key string, limit int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		for k, e := range l.m {
			if e.busy == 0 && now.Sub(e.last) > time.Hour {
				delete(l.m, k)
			}
		}
	}
	e := l.m[key]
	if e == nil || e.busy == 0 && now.Sub(e.last) > time.Hour {
		e = &limEntry{last: now}
		l.m[key] = e
	}
	if d := e.until.Sub(now); d > 0 {
		return d
	}
	if e.busy >= min(max(limit-e.fails, 1), limBusy) {
		return time.Second
	}
	e.busy++
	return 0
}

func (l *limiter) done(key string, limit int, res limResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	if e == nil {
		return
	}
	e.busy--
	switch res {
	case limOK:
		e.fails, e.until = 0, time.Time{}
	case limFailed:
		e.fails++
		e.last = time.Now()
		if e.fails >= limit {
			d := time.Minute << min(e.fails-limit, 4) // 1, 2, 4, 8, 15 minutes
			e.until = e.last.Add(min(d, 15*time.Minute))
		}
	}
	if e.busy == 0 && e.fails == 0 {
		delete(l.m, key)
	}
}

// limiterAddr: one IPv6 customer has a whole /64 to try from.
func limiterAddr(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().Is6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip
}

func (s *Server) checkPassword(hash, pw string) bool {
	s.pwSem <- struct{}{}
	defer func() { <-s.pwSem }()
	return verifyPassword(hash, pw)
}

// ---------- auth ----------

func (s *Server) authed(admin bool, h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || len(c.Value) != 64 {
			errJSON(w, 401, "cần đăng nhập")
			return
		}
		u, err := s.st.SessionUser(sha256Hex(c.Value))
		if errors.Is(err, ErrNotFound) {
			errJSON(w, 401, "phiên đăng nhập đã hết hạn")
			return
		}
		if err != nil {
			serverErr(w, err)
			return
		}
		change := r.Method != http.MethodGet && r.Method != http.MethodHead
		if admin && !u.Admin() {
			if change {
				s.accessLog(r, u.Username, "bị từ chối: "+r.Method+" "+strconv.Quote(r.URL.Path))
			}
			errJSON(w, 403, "chỉ quản trị viên được làm thao tác này")
			return
		}
		if change || r.URL.Path == "/api/admin/backup" { // the backup holds the stored passwords
			sw := &statusWriter{ResponseWriter: w, status: 200}
			h(sw, r, u)
			s.accessLog(r, u.Username, fmt.Sprintf("%s %q → %d", r.Method, r.URL.Path, sw.status))
			return
		}
		h(w, r, u)
	}
}

// accessLog notes who logged in or changed something, and from where. The
// content of a request is never logged: it may hold passwords.
func (s *Server) accessLog(r *http.Request, user, what string) {
	log.Printf("truy cập: %s từ %s: %s", user, s.clientIP(r), what)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap is for http.ResponseController (deadlines, flushing).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *User) error {
	token := randomToken(32)
	if err := s.st.CreateSession(sha256Hex(token), u.ID, time.Now().Add(sessionTTL).UnixMilli()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.isHTTPS(r) || s.cfg.CookieSecure, MaxAge: int(sessionTTL.Seconds())})
	return nil
}

func (s *Server) meData(u *User) map[string]any {
	return map[string]any{"id": u.ID, "username": u.Username, "role": u.Role, "routers": u.Routers, "version": Version, "demo": s.cfg.Demo}
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.st.CountUsers()
	if err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"needed": n == 0})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code, Username, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if n, err := s.st.CountUsers(); err != nil || n > 0 {
		errJSON(w, 409, "hệ thống đã được khởi tạo")
		return
	}
	key := limiterAddr(s.clientIP(r)) + "|setup"
	if s.lim.begin(key, limUser) > 0 {
		errJSON(w, 429, "thử sai quá nhiều lần, đợi vài phút")
		return
	}
	if s.setupCode == "" || !equalHash(strings.ToUpper(strings.TrimSpace(in.Code)), s.setupCode) {
		s.lim.done(key, limUser, limFailed)
		s.accessLog(r, "chưa có tài khoản", "mã khởi tạo SAI")
		errJSON(w, 403, "mã khởi tạo không đúng (xem cửa sổ/log của DrayPulse)")
		return
	}
	s.lim.done(key, limUser, limOK)
	if err := validUsername(in.Username); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if err := validPassword(in.Password); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	id, err := s.st.CreateUser(in.Username, hashPassword(in.Password), "admin")
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.setupCode = ""
	os.Remove(filepath.Join(s.cfg.DataDir, setupCodeFile))
	u, err := s.st.UserByID(id)
	if err != nil {
		serverErr(w, err)
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		serverErr(w, err)
		return
	}
	log.Printf("đã tạo tài khoản quản trị %q", u.Username)
	writeJSON(w, 200, s.meData(u))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) > 64 || len(in.Password) > 256 {
		errJSON(w, 401, "sai tên đăng nhập hoặc mật khẩu")
		return
	}
	addr := limiterAddr(s.clientIP(r))
	addrKey, key := "ip|"+addr, addr+"|"+strings.ToLower(in.Username)
	d := s.lim.begin(addrKey, limAddr)
	if d <= 0 {
		if d = s.lim.begin(key, limUser); d > 0 {
			s.lim.done(addrKey, limAddr, limVoid)
		}
	}
	if d > 0 {
		errJSON(w, 429, fmt.Sprintf("đăng nhập sai quá nhiều lần hoặc quá dồn dập, thử lại sau %d giây", int(math.Ceil(d.Seconds()))))
		return
	}
	u, err := s.st.UserByName(in.Username)
	ok := false
	if err == nil && !u.Disabled {
		ok = s.checkPassword(u.passHash, in.Password)
	} else {
		s.checkPassword(dummyHash, in.Password) // same timing for unknown users
	}
	if !ok {
		s.lim.done(key, limUser, limFailed)
		s.lim.done(addrKey, limAddr, limFailed)
		// an unknown name is not logged: people type passwords in the wrong box
		who := "tên không có trong hệ thống"
		if err == nil {
			who = u.Username
		}
		s.accessLog(r, who, "đăng nhập SAI")
		errJSON(w, 401, "sai tên đăng nhập hoặc mật khẩu")
		return
	}
	s.lim.done(key, limUser, limOK)
	s.lim.done(addrKey, limAddr, limVoid) // a login of one's own must not clear guesses at other names
	if err := s.startSession(w, r, u); err != nil {
		serverErr(w, err)
		return
	}
	s.accessLog(r, u.Username, "đăng nhập")
	writeJSON(w, 200, s.meData(u))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		if u, err := s.st.SessionUser(sha256Hex(c.Value)); err == nil {
			s.accessLog(r, u.Username, "đăng xuất")
		}
		s.st.DeleteSession(sha256Hex(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, u *User) { writeJSON(w, 200, s.meData(u)) }

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ Old, New string }
	if !readJSON(w, r, &in) {
		return
	}
	key := "pw|" + strconv.FormatInt(u.ID, 10)
	if s.lim.begin(key, limUser) > 0 {
		errJSON(w, 429, "thử sai quá nhiều lần, đợi vài phút")
		return
	}
	if !s.checkPassword(u.passHash, in.Old) {
		s.lim.done(key, limUser, limFailed)
		errJSON(w, 403, "mật khẩu hiện tại không đúng")
		return
	}
	s.lim.done(key, limUser, limOK)
	if err := validPassword(in.New); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if err := s.st.SetPassword(u.ID, hashPassword(in.New)); err != nil {
		serverErr(w, err)
		return
	}
	c, _ := r.Cookie(cookieName)
	s.st.DeleteUserSessions(u.ID, sha256Hex(c.Value)) // log out every other device
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- read APIs ----------

func (s *Server) visibleIDs(u *User) []int64 {
	if u.Admin() {
		return nil
	}
	return u.Routers
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, u *User) {
	evs, err := s.st.ListEvents(s.visibleIDs(u), 30)
	if err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"routers": s.hub.Views(u.CanSee, false), "events": evs, "now": nowMs()})
}

func (s *Server) routerDetail(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	v, ok := s.hub.View(id)
	if !ok {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	writeJSON(w, 200, map[string]any{"router": v, "now": nowMs()})
}

func (s *Server) history(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	hours = clampInt(hours, 1, 24*31)
	if r.URL.Query().Get("hours") == "" {
		hours = 24
	}
	// one or more interfaces (?iface=WAN1&iface=WAN2); rates of each come back
	// in "ifaces" as lists aligned with "points", the first one also in rx/tx
	var ifaces []string
	for _, n := range r.URL.Query()["iface"] {
		if n != "" && !slices.Contains(ifaces, n) && len(ifaces) < 16 {
			ifaces = append(ifaces, n)
		}
	}
	samples, err := s.st.Samples(id, nowMs()-int64(hours)*3600000)
	if err != nil {
		serverErr(w, err)
		return
	}
	bucket := max(int64(60000), int64(hours)*3600000/600/60000*60000)
	type point struct {
		T   int64    `json:"t"`
		CPU *float64 `json:"cpu"`
		Mem *float64 `json:"mem"`
		Rx  *float64 `json:"rx"`
		Tx  *float64 `json:"tx"`
	}
	type rate struct{ rx, tx, n float64 }
	type agg struct {
		cpu, mem, nc, nm float64
		ifs              []rate
	}
	type ifHistory struct {
		Rx []*float64 `json:"rx"`
		Tx []*float64 `json:"tx"`
	}
	perIface := make(map[string]*ifHistory, len(ifaces))
	for _, n := range ifaces {
		perIface[n] = &ifHistory{Rx: []*float64{}, Tx: []*float64{}}
	}
	var points []point
	cur := agg{ifs: make([]rate, len(ifaces))}
	var curT int64 = -1
	emit := func() {
		if curT < 0 {
			return
		}
		p := point{T: curT}
		avg := func(sum, n float64) *float64 {
			if n == 0 {
				return nil
			}
			v := math.Round(sum/n*10) / 10
			return &v
		}
		p.CPU, p.Mem = avg(cur.cpu, cur.nc), avg(cur.mem, cur.nm)
		for i, n := range ifaces {
			rx, tx := avg(cur.ifs[i].rx, cur.ifs[i].n), avg(cur.ifs[i].tx, cur.ifs[i].n)
			if i == 0 {
				p.Rx, p.Tx = rx, tx
			}
			perIface[n].Rx, perIface[n].Tx = append(perIface[n].Rx, rx), append(perIface[n].Tx, tx)
		}
		points = append(points, p)
	}
	for _, x := range samples {
		t := x.At / bucket * bucket
		if t != curT {
			emit()
			cur, curT = agg{ifs: make([]rate, len(ifaces))}, t
		}
		if x.CPU.Valid {
			cur.cpu += x.CPU.Float64
			cur.nc++
		}
		if x.Mem.Valid {
			cur.mem += x.Mem.Float64
			cur.nm++
		}
		if len(ifaces) > 0 {
			var d map[string][2]float64
			if json.Unmarshal([]byte(x.Data), &d) == nil {
				for i, n := range ifaces {
					if v, ok := d[n]; ok {
						cur.ifs[i].rx += v[0]
						cur.ifs[i].tx += v[1]
						cur.ifs[i].n++
					}
				}
			}
		}
	}
	emit()
	if points == nil {
		points = []point{}
	}
	writeJSON(w, 200, map[string]any{"points": points, "bucket": bucket, "ifaces": perIface})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, u *User) {
	limit := clampInt(atoi(r.URL.Query().Get("limit"), 200), 1, 2000)
	ids := s.visibleIDs(u)
	if rid := atoi(r.URL.Query().Get("router"), 0); rid > 0 {
		if !u.CanSee(int64(rid)) {
			errJSON(w, 404, "không tìm thấy router")
			return
		}
		ids = []int64{int64(rid)}
	}
	evs, err := s.st.ListEvents(ids, limit)
	if err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, evs)
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// ---------- router admin ----------

var (
	reHost     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	reIfName   = regexp.MustCompile(`^[^\x00-\x1f"\\$]{1,64}$`)
	reUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{2,32}$`)
)

func validUsername(u string) error {
	if !reUsername.MatchString(u) {
		return errors.New("tên đăng nhập 2–32 ký tự: chữ, số, dấu . _ -")
	}
	return nil
}

type routerInput struct {
	Name      string       `json:"name"`
	Mode      string       `json:"mode"`
	Host      string       `json:"host"`
	Port      int          `json:"port"`
	TLS       bool         `json:"tls"`
	VerifyTLS bool         `json:"verifyTls"`
	Username  string       `json:"username"`
	Password  *string      `json:"password"` // CLI password; nil = keep
	Opts      DrayOpts     `json:"opts"`
	SNMP      *SNMPSecrets `json:"snmp"` // nil = keep stored secrets
	Interval  int          `json:"interval"`
	WANs      []WAN        `json:"wans"`
	WANTarget string       `json:"wanTarget"`
	ChatID    string       `json:"chatId"`
	ZaloChat  string       `json:"zaloChat"`
	Enabled   bool         `json:"enabled"`
}

func (s *Server) applyRouter(r *Router, in routerInput) error {
	in.Name, in.Host, in.Username = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host), strings.TrimSpace(in.Username)
	in.ChatID = strings.TrimSpace(in.ChatID)
	in.ZaloChat = strings.TrimSpace(in.ZaloChat)
	if n := len([]rune(in.Name)); n < 1 || n > 64 {
		return errors.New("tên router 1–64 ký tự")
	}
	switch in.Mode {
	case "pull":
		if net.ParseIP(in.Host) == nil && !reHost.MatchString(in.Host) {
			return errors.New("địa chỉ router không hợp lệ (IP hoặc tên miền, không kèm http://)")
		}
		if err := validDrayOpts(&in.Opts); err != nil {
			return err
		}
		if in.SNMP != nil {
			for _, v := range []string{in.SNMP.Community, in.SNMP.AuthPass, in.SNMP.PrivPass} {
				if len(v) > 128 || strings.ContainsAny(v, "\x00\r\n") {
					return errors.New("community / mật khẩu SNMP không hợp lệ")
				}
			}
		}
		sec := SNMPSecrets{}
		if in.SNMP != nil {
			sec = *in.SNMP
		} else if r.snmpSecret != "" {
			if raw, err := s.box.Open(r.snmpSecret); err == nil {
				json.Unmarshal([]byte(raw), &sec)
			}
		}
		switch in.Opts.SNMPVersion {
		case "1", "2c":
			if sec.Community == "" {
				return errors.New("cần SNMP community (mặc định trên DrayTek là public – nên đổi)")
			}
		case "3":
			if in.Opts.SNMPUser == "" {
				return errors.New("cần user SNMPv3")
			}
			if sec.PrivPass != "" && sec.AuthPass == "" {
				return errors.New("SNMPv3: có mật khẩu mã hoá thì phải có mật khẩu xác thực")
			}
			for _, v := range []string{sec.AuthPass, sec.PrivPass} {
				if v != "" && len(v) < 8 {
					return errors.New("SNMPv3: mật khẩu xác thực/mã hoá cần ít nhất 8 ký tự")
				}
			}
		}
		if in.Opts.CLI != "" {
			if in.Username == "" || len(in.Username) > 64 {
				return errors.New("cần user đăng nhập Telnet/SSH của router")
			}
			if in.Password != nil && len(*in.Password) > 128 {
				return errors.New("mật khẩu router quá dài")
			}
			if in.Password == nil && r.secret == "" {
				return errors.New("cần mật khẩu Telnet/SSH của router")
			}
		}
		if in.SNMP != nil {
			b, _ := json.Marshal(in.SNMP)
			r.snmpSecret = s.box.Seal(string(b))
		}
	case "demo":
		if !s.cfg.Demo {
			return errors.New("chế độ demo chỉ dùng khi chạy với -demo")
		}
	default:
		return errors.New("chế độ kết nối không hợp lệ")
	}
	if in.Interval == 0 {
		in.Interval = 15
	}
	if in.Interval < 5 || in.Interval > 300 {
		return errors.New("chu kỳ đọc 5–300 giây")
	}
	if len(in.WANs) > 8 {
		return errors.New("tối đa 8 WAN")
	}
	seen := map[string]bool{}
	for i := range in.WANs {
		in.WANs[i].Iface, in.WANs[i].Label = strings.TrimSpace(in.WANs[i].Iface), strings.TrimSpace(in.WANs[i].Label)
		if !reIfName.MatchString(in.WANs[i].Iface) || seen[in.WANs[i].Iface] || len([]rune(in.WANs[i].Label)) > 40 {
			return errors.New("danh sách WAN không hợp lệ hoặc bị trùng")
		}
		seen[in.WANs[i].Iface] = true
	}
	if in.WANTarget == "" {
		in.WANTarget = "8.8.8.8"
	}
	if ip := net.ParseIP(in.WANTarget); ip == nil {
		return errors.New("IP kiểm tra Internet không hợp lệ")
	}
	if in.ZaloChat != "" && !reZaloChat.MatchString(in.ZaloChat) {
		return errors.New("Chat ID Zalo của router không hợp lệ")
	}
	if in.ChatID != "" && !reChat.MatchString(in.ChatID) {
		return errors.New("Chat ID nhóm không hợp lệ")
	}
	r.Name, r.Mode, r.Host, r.Port, r.TLS, r.VerifyTLS, r.Username = in.Name, in.Mode, in.Host, in.Port, in.TLS, in.VerifyTLS, in.Username
	r.Interval, r.WANs, r.WANTarget, r.ChatID, r.Enabled = in.Interval, in.WANs, in.WANTarget, in.ChatID, in.Enabled
	r.ZaloChat = in.ZaloChat
	if in.Mode == "pull" {
		// whether DrayPulse switched Bind IP to MAC on is router state, not a setting;
		// extra syslog senders are managed from the Syslog tab
		in.Opts.Block.TurnedOn = r.Opts.Block.TurnedOn
		in.Opts.Block.AutoPaused, in.Opts.Block.AutoPausedAt = r.Opts.Block.AutoPaused, r.Opts.Block.AutoPausedAt
		in.Opts.SyslogFrom = r.Opts.SyslogFrom
		r.Opts = in.Opts
	}
	if r.WANs == nil {
		r.WANs = []WAN{}
	}
	if in.Password != nil {
		r.secret = s.box.Seal(*in.Password)
	}
	r.HasPassword, r.HasSNMPSecret = r.secret != "", r.snmpSecret != ""
	return nil
}

func (s *Server) adminRouters(w http.ResponseWriter, r *http.Request, u *User) {
	rs, err := s.st.ListRouters()
	if err != nil {
		serverErr(w, err)
		return
	}
	if rs == nil {
		rs = []*Router{}
	}
	out := map[string]any{"routers": rs}
	if sl := s.hub.syslog; sl != nil {
		out["syslog"] = map[string]any{"listening": sl.Addrs, "failed": sl.Fails}
	}
	writeJSON(w, 200, out)
}

func (s *Server) saveRouter(w http.ResponseWriter, r *http.Request, u *User) {
	var in routerInput
	if !readJSON(w, r, &in) {
		return
	}
	rt := &Router{}
	if id := pathID(r, "id"); id > 0 {
		var err error
		if rt, err = s.st.GetRouter(id); err != nil {
			serverErr(w, err)
			return
		}
	}
	if err := s.applyRouter(rt, in); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	if err := s.st.SaveRouter(rt); err != nil {
		serverErr(w, err)
		return
	}
	if err := s.hub.Reload(rt.ID); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, rt)
}

func (s *Server) deleteRouter(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if r.URL.Query().Get("force") != "1" { // force: the router is gone for good, or cannot be reached
		ctx, cancel := routerOp(w, r, 5*time.Minute)
		defer cancel()
		if err := s.hub.ReleaseRouter(ctx, id, u.Username); err != nil {
			errJSON(w, 409, "chưa gỡ được các mục chặn của DrayPulse trên router: "+err.Error())
			return
		}
	}
	if err := s.st.DeleteRouter(id); err != nil {
		serverErr(w, err)
		return
	}
	s.hub.Reload(id)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// testRouter connects with the submitted settings (or the stored secrets)
// and reports model, firmware and interface names for the WAN picker.
func (s *Server) testRouter(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		routerInput
		ID int64 `json:"id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	rt := &Router{}
	if in.ID > 0 {
		if old, err := s.st.GetRouter(in.ID); err == nil {
			rt = old
		}
	}
	in.Mode = "pull"
	in.Name = "test"
	if err := s.applyRouter(rt, in.routerInput); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	src, err := s.hub.newSource(rt)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	defer src.Close()
	if in.ID > 0 {
		defer s.hub.sharedCLI(in.ID, src)() // unchanged login: use the running session
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	out := map[string]any{"ok": true}
	var warnings []string
	res, err := src.Fetch(ctx, "/system/resource", resourceProps)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	if len(res) > 0 {
		out["version"], out["board"] = res[0]["version"], res[0]["board-name"]
		if res[0]["board-name"] == "" && rt.Opts.SNMPVersion != "off" {
			warnings = append(warnings, "Thiết bị trả lời SNMP nhưng không giống router DrayTek (không thấy model Vigor).")
		}
	}
	if id, err := src.Fetch(ctx, "/system/identity", nil); err == nil && len(id) > 0 {
		out["identity"] = id[0]["name"]
	}
	names := []string{}
	if ifs, err := src.Fetch(ctx, "/interface", nil); err == nil {
		for _, i := range ifs {
			names = append(names, i["name"])
		}
	}
	out["interfaces"] = names
	if wl, err := src.Fetch(ctx, "/interface/list/member", nil); err == nil {
		wans := []string{}
		for _, x := range wl {
			wans = append(wans, x["interface"])
		}
		out["wans"] = wans
	}
	if src.cli != nil {
		if o, err := src.cli.Run(ctx, "sys version"); err != nil {
			warnings = append(warnings, "Telnet/SSH: "+err.Error())
		} else if v := parseSysVersion(o["sys version"]); v["model"] != "" {
			out["cli"] = v["model"] + " " + v["version"]
		} else {
			warnings = append(warnings, "Telnet/SSH đăng nhập được nhưng không đọc được lệnh sys version.")
		}
	}
	if _, err := localPing(ctx, "127.0.0.1", 1); err != nil {
		warnings = append(warnings, "Máy DrayPulse không ping được (cần quyền ICMP): "+err.Error())
	}
	out["warnings"] = warnings
	writeJSON(w, 200, out)
}

// ---------- monitors & topology ----------

var monitorKinds = map[string]bool{"device": true, "switch": true, "ap": true, "camera": true, "server": true, "printer": true, "phone": true, "virtual": true}

func (s *Server) saveMonitor(w http.ResponseWriter, r *http.Request, u *User) {
	var in Monitor
	if !readJSON(w, r, &in) {
		return
	}
	m := &Monitor{}
	if mid := pathID(r, "mid"); mid > 0 {
		var err error
		if m, err = s.st.GetMonitor(mid); err != nil {
			serverErr(w, err)
			return
		}
	} else {
		m.RouterID = pathID(r, "id")
		if _, err := s.st.GetRouter(m.RouterID); err != nil {
			serverErr(w, err)
			return
		}
	}
	in.Name, in.IP = strings.TrimSpace(in.Name), strings.TrimSpace(in.IP)
	if n := len([]rune(in.Name)); n < 1 || n > 64 {
		errJSON(w, 400, "tên thiết bị 1–64 ký tự")
		return
	}
	if !monitorKinds[in.Kind] {
		errJSON(w, 400, "loại thiết bị không hợp lệ")
		return
	}
	if in.Kind != "virtual" && net.ParseIP(in.IP) == nil {
		errJSON(w, 400, "IP không hợp lệ")
		return
	}
	if in.Kind == "virtual" {
		in.IP = ""
	}
	if !oneOf(in.RepeatMin, 0, 15, 30, 60, 120) {
		errJSON(w, 400, "chu kỳ nhắc lại không hợp lệ")
		return
	}
	if in.ParentID != nil {
		// parent must exist on the same router and must not create a loop
		cur := *in.ParentID
		for depth := 0; ; depth++ {
			if cur == m.ID || depth > 200 {
				errJSON(w, 400, "nối thiết bị tạo thành vòng lặp")
				return
			}
			p, err := s.st.GetMonitor(cur)
			if err != nil || p.RouterID != m.RouterID {
				errJSON(w, 400, "thiết bị cha không hợp lệ")
				return
			}
			if p.ParentID == nil {
				break
			}
			cur = *p.ParentID
		}
	}
	m.Name, m.IP, m.Kind, m.ParentID, m.Enabled, m.Notify, m.RepeatMin = in.Name, in.IP, in.Kind, in.ParentID, in.Enabled, in.Notify, in.RepeatMin
	if err := s.st.SaveMonitor(m); err != nil {
		serverErr(w, err)
		return
	}
	s.hub.ReloadMonitors(m.RouterID)
	writeJSON(w, 200, m)
}

func (s *Server) deleteMonitor(w http.ResponseWriter, r *http.Request, u *User) {
	m, err := s.st.GetMonitor(pathID(r, "mid"))
	if err != nil {
		serverErr(w, err)
		return
	}
	if err := s.st.DeleteMonitor(m); err != nil {
		serverErr(w, err)
		return
	}
	s.hub.ReloadMonitors(m.RouterID)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) saveLayout(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Nodes []NodePos `json:"nodes"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Nodes) > 2000 {
		errJSON(w, 400, "quá nhiều nút")
		return
	}
	for _, n := range in.Nodes {
		if math.IsNaN(n.X) || math.IsNaN(n.Y) || math.Abs(n.X) > 1e5 || math.Abs(n.Y) > 1e5 {
			errJSON(w, 400, "toạ độ không hợp lệ")
			return
		}
	}
	id := pathID(r, "id")
	if err := s.st.SaveLayout(id, in.Nodes); err != nil {
		serverErr(w, err)
		return
	}
	if err := s.hub.ReloadLayout(id); err != nil && !errors.Is(err, ErrNotFound) {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- users ----------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, u *User) {
	users, err := s.st.ListUsers()
	if err != nil {
		serverErr(w, err)
		return
	}
	if users == nil {
		users = []User{}
	}
	writeJSON(w, 200, users)
}

func (s *Server) saveUser(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Username string  `json:"username"`
		Password string  `json:"password"`
		Role     string  `json:"role"`
		Disabled bool    `json:"disabled"`
		Routers  []int64 `json:"routers"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Role != "admin" && in.Role != "viewer" {
		errJSON(w, 400, "vai trò không hợp lệ")
		return
	}
	if in.Password != "" {
		if err := validPassword(in.Password); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
	}
	id := pathID(r, "uid")
	if id == 0 {
		if err := validUsername(in.Username); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		if in.Password == "" {
			errJSON(w, 400, "tài khoản mới cần mật khẩu")
			return
		}
		var err error
		if id, err = s.st.CreateUser(in.Username, hashPassword(in.Password), in.Role); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
	} else {
		target, err := s.st.UserByID(id)
		if err != nil {
			serverErr(w, err)
			return
		}
		if target.Admin() && (in.Role != "admin" || in.Disabled) {
			if n, _ := s.st.CountAdmins(); n <= 1 {
				errJSON(w, 400, "phải còn ít nhất một quản trị viên đang hoạt động")
				return
			}
			if target.ID == u.ID {
				errJSON(w, 400, "không thể tự hạ quyền hoặc khoá chính mình")
				return
			}
		}
		if in.Password != "" {
			if err := s.st.SetPassword(id, hashPassword(in.Password)); err != nil {
				serverErr(w, err)
				return
			}
			s.st.DeleteUserSessions(id, "")
		}
	}
	if err := s.st.UpdateUser(id, in.Role, in.Disabled, in.Routers); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "uid")
	if id == u.ID {
		errJSON(w, 400, "không thể xoá chính mình")
		return
	}
	target, err := s.st.UserByID(id)
	if err != nil {
		serverErr(w, err)
		return
	}
	if target.Admin() {
		if n, _ := s.st.CountAdmins(); n <= 1 {
			errJSON(w, 400, "phải còn ít nhất một quản trị viên")
			return
		}
	}
	if err := s.st.DeleteUser(id); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- settings & backup ----------

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, u *User) {
	cur := s.settings.Get()
	has := map[string]bool{"telegram": cur.TGToken != "", "zalo": cur.ZaloToken != ""}
	ok := map[string]bool{}
	for ch, h := range has {
		ok[ch] = !h || s.settings.Token(ch) != ""
	}
	cur.TGToken, cur.ZaloToken = "", ""
	cur.AIKey, cur.AIProviders = "", nil
	writeJSON(w, 200, map[string]any{"settings": cur, "hasToken": has, "tokenOk": ok, "errors": s.n.LastErrors(),
		"aiProviders": s.providerViews(),
		"recentChats": s.n.Recent(), "version": Version, "dataDir": s.cfg.DataDir})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, u *User) {
	var in SettingsInput
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.settings.Update(in); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.getSettings(w, r, u)
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Channel string `json:"channel"`
		Chat    string `json:"chat"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	chat := strings.TrimSpace(in.Chat)
	if chat == "" {
		chat = s.settings.AdminChat(in.Channel)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.n.Test(ctx, in.Channel, chat); err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) setClientName(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	mac := normMAC(r.PathValue("mac"))
	name := strings.TrimSpace(in.Name)
	if mac == "" || len([]rune(name)) > 64 {
		errJSON(w, 400, "MAC hoặc tên không hợp lệ (tên tối đa 64 ký tự)")
		return
	}
	id := pathID(r, "id")
	if _, err := s.st.GetRouter(id); err != nil {
		serverErr(w, err)
		return
	}
	if err := s.hub.SetAlias(id, mac, name); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- audits ----------

func (s *Server) startAudit(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Provider string `json:"provider"`
	}
	json.NewDecoder(r.Body).Decode(&in) // body is optional
	id, err := s.audit.Start(pathID(r, "id"), "manual", in.Provider)
	if errors.Is(err, ErrNotFound) {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	if err != nil {
		errJSON(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}

func (s *Server) listAudits(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	list, err := s.st.ListAudits(id, 30)
	if err != nil {
		serverErr(w, err)
		return
	}
	st := s.settings.Get()
	writeJSON(w, 200, map[string]any{"running": s.audit.Running(id), "reports": list,
		"aiReady": st.AIConsent && len(s.settings.ProviderOrder("")) > 0, "providers": s.providerViews(), "aiDefault": st.AIDefault})
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request, u *User) {
	rep, err := s.st.GetAudit(pathID(r, "aid"))
	if err != nil || !u.CanSee(rep.RouterID) {
		errJSON(w, 404, "không tìm thấy báo cáo")
		return
	}
	if rep.Status == "running" {
		if live := s.audit.Running(rep.RouterID); live != nil && live.ID == rep.ID {
			rep = live
		}
	}
	writeJSON(w, 200, rep)
}

// help serves the embedded user guide (Markdown) to signed-in users.
func (s *Server) help(w http.ResponseWriter, r *http.Request, u *User) {
	writeJSON(w, 200, map[string]string{"markdown": docs.Guide, "version": Version})
}

// ---------- AI accounts ----------

type providerView struct {
	AIProvider
	HasKey bool `json:"hasKey"`
	KeyOK  bool `json:"keyOk"`
	Usable bool `json:"usable"`
}

func (s *Server) providerViews() []providerView {
	out := []providerView{}
	for _, p := range s.settings.Get().AIProviders {
		key := s.settings.ProviderKey(p.ID)
		v := providerView{AIProvider: p, HasKey: p.Key != "", KeyOK: p.Key == "" || key != "", Usable: s.settings.usable(p)}
		v.Key = ""
		out = append(out, v)
	}
	return out
}

func (s *Server) saveProvider(w http.ResponseWriter, r *http.Request, u *User) {
	var in AIProviderInput
	if !readJSON(w, r, &in) {
		return
	}
	p, err := s.settings.SaveProvider(in)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.settings.DeleteProvider(r.PathValue("pid")); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) setDefaultProvider(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.settings.SetDefaultProvider(in.ID); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// listProviderModels checks the key and returns the models the account can use.
// It works for unsaved forms: a typed key wins, otherwise the stored one is used.
func (s *Server) listProviderModels(w http.ResponseWriter, r *http.Request, u *User) {
	var in AIProviderInput
	if !readJSON(w, r, &in) {
		return
	}
	if in.Name == "" {
		in.Name = "test"
	}
	key := ""
	if in.Key != nil {
		key = strings.TrimSpace(*in.Key)
	} else if in.ID != "" {
		key = s.settings.ProviderKey(in.ID)
	}
	empty := ""
	in.Key = &empty // validation only; never stored here
	if in.Kind == "anthropic" {
		in.Key = &key
	}
	p, err := s.settings.resolveProvider(in)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	models, err := listModels(ctx, p, key, s.audit.apiBase)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"models": models})
}

func (s *Server) deleteAudit(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.st.DeleteAudit(pathID(r, "aid")); err != nil {
		serverErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) backup(w http.ResponseWriter, r *http.Request, u *User) {
	tmp := filepath.Join(s.cfg.DataDir, "backup-"+randomToken(6)+".db")
	defer os.Remove(tmp)
	if err := s.st.Backup(tmp); err != nil {
		serverErr(w, err)
		return
	}
	f, err := os.Open(tmp)
	if err != nil {
		serverErr(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="draypulse-`+time.Now().Format("20060102-1504")+`.db"`)
	if fi, err := f.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10)) // a cut download shows as failed
	}
	if err := copySlow(w, f, backupStall); err != nil {
		log.Printf("tải bản sao lưu bị ngắt: %v", err)
	}
}

// backupStall: a download is given up when the browser takes nothing for this
// long, however long the whole file needs.
const backupStall = 60 * time.Second

// copySlow sends f past the server's write timeout, as long as it moves.
func copySlow(w http.ResponseWriter, f io.Reader, stall time.Duration) error {
	rc := http.NewResponseController(w)
	for {
		rc.SetWriteDeadline(time.Now().Add(stall))
		if _, err := io.CopyN(w, f, 64<<10); err == io.EOF {
			return rc.Flush()
		} else if err != nil {
			return err
		}
	}
}

// ---------- MAC blocking ----------

func (s *Server) listBlocks(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy")
		return
	}
	live := r.URL.Query().Get("live") == "1" && u.Role == "admin"
	st, err := s.hub.BlockState(r.Context(), id, live)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) blockClient(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		MAC       string `json:"mac"`
		IP        string `json:"ip"`
		Name      string `json:"name"`
		Host      string `json:"host"`
		Note      string `json:"note"`
		MatchHost bool   `json:"matchHost"`
		IPOnly    bool   `json:"ipOnly"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Note = truncateUTF8(strings.TrimSpace(in.Name), 64), truncateUTF8(strings.TrimSpace(in.Note), 200)
	in.Host = truncateUTF8(strings.TrimSpace(in.Host), 64)
	in.IP = strings.TrimSpace(in.IP)
	if in.IP != "" && net.ParseIP(in.IP) == nil {
		errJSON(w, 400, "IP không hợp lệ")
		return
	}
	if in.IP != "" && in.IP == s.clientIP(r) {
		errJSON(w, 400, "đây là IP của máy bạn đang dùng để mở DrayPulse – chặn sẽ mất kết nối")
		return
	}
	ctx, cancel := routerOp(w, r, 90*time.Second)
	defer cancel()
	id := pathID(r, "id")
	if in.MAC != "" && !in.IPOnly {
		d, err := s.hub.BlockDevice(ctx, id, in.MAC, in.IP, in.Name, in.Host, in.Note, in.MatchHost, u.Username)
		if err != nil {
			errJSON(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, d)
		return
	}
	if in.IP == "" {
		errJSON(w, 400, "cần IP hoặc MAC")
		return
	}
	b, err := s.hub.BlockClient(ctx, id, in.IP, in.MAC, in.Name, in.Note, u.Username)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, b)
}

func (s *Server) unblockClient(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := routerOp(w, r, 90*time.Second)
	defer cancel()
	if err := s.hub.UnblockClient(ctx, pathID(r, "id"), r.PathValue("ip"), u.Username); err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) unblockDevice(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := routerOp(w, r, 90*time.Second)
	defer cancel()
	if err := s.hub.UnblockDevice(ctx, pathID(r, "id"), r.PathValue("mac"), u.Username); err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// unblockAll removes every DrayPulse block of a router (the UI asks first).
func (s *Server) unblockAll(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := routerOp(w, r, 5*time.Minute)
	defer cancel()
	n, err := s.hub.UnblockAll(ctx, pathID(r, "id"), u.Username)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"removed": n})
}

func (s *Server) resumeAutoBlock(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.hub.ResumeAuto(pathID(r, "id"), u.Username); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) acceptSuggestion(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := routerOp(w, r, 90*time.Second)
	defer cancel()
	d, err := s.hub.AcceptSuggestion(ctx, pathID(r, "id"), r.PathValue("mac"), u.Username)
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) dismissSuggestion(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.hub.DismissSuggestion(pathID(r, "id"), r.PathValue("mac"), u.Username); err != nil {
		errJSON(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- syslog diagnostics ----------

func (s *Server) syslogStatus(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy")
		return
	}
	rt, err := s.st.GetRouter(id)
	if err != nil {
		serverErr(w, err)
		return
	}
	sl := s.hub.syslog
	if sl == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	st := sl.Status(id, rt.Opts.SyslogFrom)
	if u.Role != "admin" {
		st.Unknown = []srcStat{} // other routers' senders are not this viewer's business
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "status": st, "host": rt.Host})
}

func (s *Server) setSyslogSources(w http.ResponseWriter, r *http.Request, change func([]string) []string) {
	id := pathID(r, "id")
	rt, err := s.st.GetRouter(id)
	if err != nil {
		serverErr(w, err)
		return
	}
	rt.Opts.SyslogFrom = change(rt.Opts.SyslogFrom)
	if len(rt.Opts.SyslogFrom) > 8 {
		errJSON(w, 400, "tối đa 8 địa chỉ gửi syslog cho một router")
		return
	}
	if err := s.st.SaveRouter(rt); err != nil {
		serverErr(w, err)
		return
	}
	if err := s.hub.Reload(id); err != nil {
		serverErr(w, err)
		return
	}
	if s.hub.syslog != nil {
		s.hub.syslog.Invalidate()
	}
	writeJSON(w, 200, map[string]any{"syslogFrom": rt.Opts.SyslogFrom})
}

func (s *Server) addSyslogSource(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		IP string `json:"ip"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ip := net.ParseIP(strings.TrimSpace(in.IP))
	if ip == nil {
		errJSON(w, 400, "IP không hợp lệ")
		return
	}
	// one sender belongs to one router
	routers, _ := s.st.ListRouters()
	for _, o := range routers {
		if o.ID == pathID(r, "id") {
			continue
		}
		for _, x := range o.Opts.SyslogFrom {
			if x == ip.String() {
				errJSON(w, 400, "IP này đang được gán cho router "+o.Name)
				return
			}
		}
	}
	s.setSyslogSources(w, r, func(l []string) []string {
		for _, x := range l {
			if x == ip.String() {
				return l
			}
		}
		return append(l, ip.String())
	})
}

func (s *Server) removeSyslogSource(w http.ResponseWriter, r *http.Request, u *User) {
	ip := r.PathValue("ip")
	s.setSyslogSources(w, r, func(l []string) []string {
		out := []string{}
		for _, x := range l {
			if x != ip {
				out = append(out, x)
			}
		}
		return out
	})
}

// ---------- CLI diagnostics: run one read-only command, show raw output ----------

// diagCommands are offered in the UI; only these can be run from it.
var diagCommands = []string{"sys version", "wan status", "show status", "ip arp status", "srv dhcp status",
	"vlan status", "show lan", "sys iface", "ip bindmac show", "mngt rmtcfg status", "ip dhcpc status",
	"show session", "vpn list", "ip route status", "ip session status", "ip session show", "ip dataflowmonitor status"}

func (s *Server) runCLI(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Cmd string `json:"cmd"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !slicesContains(diagCommands, in.Cmd) {
		errJSON(w, 400, "lệnh không nằm trong danh sách cho phép")
		return
	}
	rs := s.hub.get(pathID(r, "id"))
	if rs == nil {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	cli, done, err := s.hub.blockCLI(rs)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	defer done()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := cli.RunWrite(ctx, in.Cmd) // RunWrite: also allows the read-only "ip bindmac show"
	if err != nil {
		errJSON(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cmd": in.Cmd, "output": out[in.Cmd]})
}

// ---------- SSH host key ----------

// sshEndpoint is the saved SSH address of a router ("" when it does not use SSH).
func sshEndpoint(r *Router) string {
	if r.Mode != "pull" || r.Opts.CLI != "ssh" {
		return ""
	}
	return newCLIClient(CLIConfig{Proto: "ssh", Host: r.Host, Port: r.Opts.CLIPort}).addr()
}

func (s *Server) sshKey(w http.ResponseWriter, r *http.Request, u *User) {
	rt, err := s.st.GetRouter(pathID(r, "id"))
	if err != nil {
		serverErr(w, err)
		return
	}
	known, offered := "", ""
	if addr := sshEndpoint(rt); addr != "" {
		if known, offered, err = s.hub.hostKeys.status(addr); err != nil {
			serverErr(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]string{"known": known, "offered": offered})
}

func (s *Server) acceptSSHKey(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	rt, err := s.st.GetRouter(pathID(r, "id"))
	if err != nil {
		serverErr(w, err)
		return
	}
	if err := s.hub.hostKeys.accept(sshEndpoint(rt), in.Fingerprint); err != nil {
		errJSON(w, 409, err.Error())
		return
	}
	s.st.AddEvent(rt.ID, nowMs(), "info", u.Username+" đã chấp nhận khoá SSH mới của router: "+in.Fingerprint)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- rogue DHCP scan ----------

func (s *Server) dhcpScanLast(w http.ResponseWriter, r *http.Request, u *User) {
	writeJSON(w, 200, map[string]any{"scan": s.hub.dhcp.Last()})
}

func (s *Server) dhcpScanNow(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, 200, map[string]any{"scan": s.hub.ScanDHCP(ctx)})
}

func (s *Server) routerFlows(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r, "id")
	if !u.CanSee(id) {
		errJSON(w, 404, "không tìm thấy")
		return
	}
	rs := s.hub.get(id)
	if rs == nil {
		errJSON(w, 404, "không tìm thấy router")
		return
	}
	src := r.URL.Query().Get("src")
	if src != "" && net.ParseIP(src) == nil {
		errJSON(w, 400, "IP không hợp lệ")
		return
	}
	writeJSON(w, 200, rs.FlowStats(src))
}
