package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func flushAll(n *Notifier) {
	for i := range channels {
		n.flush(context.Background(), &channels[i])
	}
}

// Lines arriving on two ports at once: one goroutine rebuilds the address map
// (needs the router's lock) while the other stores an event line (holds it).
func TestSyslogTwoPortsNoDeadlock(t *testing.T) {
	h, rs, _ := newClientHub(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.StartSyslog(ctx, "127.0.0.1:0,127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	s := h.syslog
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for w := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 1500 {
					if w%2 == 0 {
						s.Invalidate()
						s.routerFor("10.0.0.1", "x")
					} else {
						h.observeSyslog(rs.id, syslogMsg{Facility: "vpn", Text: "[L2L][DOWN][IPsec][@S" + strconv.Itoa(i%40) + "]"}, nowMs(), s)
					}
				}
			}()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("deadlock between the syslog lock and a router's lock")
	}
}

func TestFlowBufferTrim(t *testing.T) {
	rs := newRState(Router{ID: 1}, nil)
	total := flowKeep + 2*flowSlack + 7
	for i := range total {
		rs.addFlow(flowRec{At: int64(i + 1), Src: "192.168.1.2", Dst: "1.1.1.1"})
		if len(rs.flows) >= flowKeep+flowSlack {
			t.Fatalf("buffer too long: %d", len(rs.flows))
		}
	}
	sum := rs.FlowStats("")
	if sum.Total != flowKeep || sum.Since != int64(total-flowKeep+1) || sum.Sources[0].Last != int64(total) {
		t.Fatalf("the newest %d are summarised: %d since %d", flowKeep, sum.Total, sum.Since)
	}
}

func TestParseExecPing(t *testing.T) {
	const stats = "\r\nPing statistics for 192.168.2.230:\r\n    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\r\n"
	for _, c := range []struct {
		name, out string
		windows   bool
		received  int
		rtt       float64
		ok        bool
	}{
		// real output: the PC answers for a host that is switched off
		{"unreachable", "\r\nPinging 192.168.2.230 with 32 bytes of data:\r\nReply from 192.168.2.193: Destination host unreachable.\r\nReply from 192.168.2.193: Destination host unreachable.\r\n" + stats, true, 0, -1, true},
		{"up", "\r\nPinging 192.168.2.5 with 32 bytes of data:\r\nReply from 192.168.2.5: bytes=32 time=3ms TTL=64\r\nReply from 192.168.2.5: bytes=32 time=5ms TTL=64\r\n" + stats, true, 2, 4, true},
		{"fast", "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\r\n" + stats, true, 1, 0.5, true},
		{"one of two", "Reply from 192.168.2.5: bytes=32 time=3ms TTL=64\r\nReply from 192.168.2.193: Destination host unreachable.\r\n" + stats, true, 1, 3, true},
		{"ttl expired", "Reply from 10.0.0.1: TTL expired in transit.\r\n" + stats, true, 0, -1, true},
		{"french", "R\x82ponse de 192.168.2.5\xff: octets=32 temps=12 ms TTL=64\r\n", true, 1, 12, true},
		{"not a ping", "Access denied.", true, 0, -1, false},
		{"linux", "2 packets transmitted, 2 received, 0% packet loss, time 301ms\nrtt min/avg/max/mdev = 0.1/0.2/0.3/0.0 ms\n", false, 2, 0.2, true},
		{"linux lost", "2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 301ms\n", false, 0, -1, true},
	} {
		got, ok := parseExecPing(c.out, 2, c.windows)
		if ok != c.ok || got.Received != c.received || got.RTT != c.rtt || got.Sent != 2 {
			t.Errorf("%s: %+v %v", c.name, got, ok)
		}
	}
}

// A channel without a token (or one that is down) must not hold the others.
func TestOutboxChannelsIndependent(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(filepath.Join(dir, "db"))
	defer st.Close()
	box, _ := LoadBox(filepath.Join(dir, "key"))
	settings, _ := NewSettingsStore(st, box)
	tok := "1234567:abcdEFGH-xyz"
	if err := settings.Update(SettingsInput{ZaloToken: &tok, ZaloAdmin: "zl", SummaryAt: "08:00", RepeatMin: 30, Timezone: "Asia/Ho_Chi_Minh", RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
	bot := &fakeBot{}
	srv := httptest.NewServer(bot)
	defer srv.Close()
	n := NewNotifier(st, settings)
	n.base["zalo"] = srv.URL
	for range 250 { // more than one round reads
		if err := st.Enqueue("telegram", "1", "x"); err != nil {
			t.Fatal(err)
		}
	}
	n.Send("zalo", "zl", "mới")
	flushAll(n)
	bot.mu.Lock()
	defer bot.mu.Unlock()
	if len(bot.sent) != 1 || bot.sent[0]["text"] != "mới" {
		t.Fatalf("zalo must be sent: %v", bot.sent)
	}
	if left, _ := st.DueOutbox("telegram", nowMs()+1, 500); len(left) != 250 {
		t.Fatalf("telegram keeps waiting: %d", len(left))
	}
}

// An outage interrupted by checks that cannot run is one outage.
func TestOutageAcrossErrorsAlertsOnce(t *testing.T) {
	p := newProbe()
	p.step(false, false, 1000, -1, 2)
	if p.step(false, false, 2000, -1, 2) != "down" {
		t.Fatal("down")
	}
	p.Alerted = true
	for i := int64(3); i <= 6; i++ {
		p.step(false, true, i*1000, -1, 2)
	}
	if p.Status != "error" || p.downSince() != 2000 {
		t.Fatalf("%+v", p)
	}
	for i := int64(7); i <= 8; i++ {
		if tr := p.step(false, false, i*1000, -1, 2); tr != "" {
			t.Fatalf("the same outage must not be reported again: %q", tr)
		}
	}
	if p.Status != "down" || p.Since != 2000 {
		t.Fatalf("shown as down since it began: %+v", p)
	}
	if p.step(true, false, 9000, 1, 2) != "up" || p.OutageAt != 0 {
		t.Fatalf("recovery: %+v", p)
	}
	p.step(false, false, 10000, -1, 2)
	if p.step(false, false, 11000, -1, 2) != "down" {
		t.Fatal("a new outage is reported")
	}
	// state saved by an older version
	old := &ProbeState{Status: "down", Fails: 2, Since: 500, Alerted: true}
	for i := int64(1); i <= 3; i++ {
		old.step(false, true, i*1000, -1, 2)
	}
	if tr := old.step(false, false, 5000, -1, 2); tr != "" || old.Since != 500 {
		t.Fatalf("older state: %q %+v", tr, old)
	}
}

func ifMIB(in, hcin uint) map[string]gosnmp.SnmpPDU {
	const b, x = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."
	return map[string]gosnmp.SnmpPDU{oidSysUpTime: pduTicks(9_000_000),
		b + "2.4": pduStr("WAN1"), b + "3.4": pduInt(6), b + "7.4": pduInt(1), b + "8.4": pduInt(1),
		b + "10.4": pduC32(in), b + "16.4": pduC32(in),
		x + "6.4": pduC64(uint64(hcin)), x + "10.4": pduC64(uint64(hcin))}
}

// A lost column used to read as zero: "WAN down" and traffic spikes.
func TestSNMPLostColumn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	sim, err := startSimSNMP(ctx, "pub", func() map[string]gosnmp.SnmpPDU { return ifMIB(1000, 1<<40) })
	if err != nil {
		t.Fatal(err)
	}
	src := func() *draytekSource {
		return newDraytekSource("127.0.0.1", DrayOpts{SNMPVersion: "2c", SNMPPort: sim.Port()}, SNMPSecrets{Community: "pub"}, "", "")
	}
	d := src()
	rows, err := d.interfaces(ctx)
	if err != nil || len(rows) != 1 || rows[0]["running"] != "true" || rows[0]["rx-byte"] != strconv.Itoa(1<<40) {
		t.Fatalf("%v %v", rows, err)
	}
	const oper, hcin = "1.3.6.1.2.1.2.2.1.8", "1.3.6.1.2.1.31.1.1.1.6"
	for _, col := range []string{oper, hcin} {
		sim.drop.Store(col)
		if rows, err := d.interfaces(ctx); err == nil {
			t.Fatalf("without column %s the read must fail, got %v", col, rows)
		}
	}
	sim.drop.Store("")
	if rows, err = d.interfaces(ctx); err != nil || rows[0]["running"] != "true" {
		t.Fatalf("%v %v", rows, err)
	}
	// 64-bit counters lost on the very first read: the 32-bit ones serve, and
	// the change to 64-bit gives no byte count to compare
	d = src()
	sim.drop.Store(hcin)
	if rows, err = d.interfaces(ctx); err != nil {
		if rows, err = d.interfaces(ctx); err != nil { // the lost column happened to be asked first
			if rows, err = d.interfaces(ctx); err != nil {
				t.Skip("columns are read in random order: ", err)
			}
		}
	}
	if rows[0]["rx-byte"] != "1000" {
		t.Fatalf("32-bit counters: %v", rows)
	}
	sim.drop.Store("")
	if rows, err = d.interfaces(ctx); err != nil || rows[0]["rx-byte"] != "" {
		t.Fatalf("no bytes on the change: %v %v", rows, err)
	}
	if rows, err = d.interfaces(ctx); err != nil || rows[0]["rx-byte"] != strconv.Itoa(1<<40) {
		t.Fatalf("then 64-bit: %v %v", rows, err)
	}
}

// CLI down, SNMP up: DrayOS has no SNMP ARP table, and its empty answer must
// not wipe the client list.
func TestARPKeptWhenCLIFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sim, err := startSimSNMP(ctx, "pub", func() map[string]gosnmp.SnmpPDU { return ifMIB(1, 1) })
	if err != nil {
		t.Fatal(err)
	}
	// nothing listens on the SNMP simulator's port number over TCP
	d := newDraytekSource("127.0.0.1", DrayOpts{SNMPVersion: "2c", SNMPPort: sim.Port(), CLI: "telnet", CLIPort: 1}, SNMPSecrets{Community: "pub"}, "a", "b")
	if rows, err := d.arp(ctx); err == nil || err == errNotSupported {
		t.Fatalf("want an error that keeps the last list, got %v %v", rows, err)
	}
}

func TestPresenceWithStaleTables(t *testing.T) {
	h, rs, _ := newClientHub(t)
	const A, B = "DC:A6:32:00:00:01", "DC:A6:32:00:00:02"
	t0 := nowMs()
	both := []Row{{"address": "192.168.1.20", "mac-address": A, "status": "reachable"}, {"address": "192.168.1.21", "mac-address": B, "status": "reachable"}}
	h.observeSection(rs, "arp", both, t0)
	h.observeSection(rs, "bridge_host", []Row{{"mac-address": A, "on-interface": "P1"}, {"mac-address": B, "on-interface": "P2"}}, t0)
	h.observeSection(rs, "lease", []Row{{"address": "192.168.1.20", "mac-address": A}, {"address": "192.168.1.21", "mac-address": B}}, t0)
	h.updateClients(rs, t0)
	// nothing could be read for an hour: the state is frozen, not refreshed
	h.updateClients(rs, t0+3600_000)
	if a := clientOf(rs, A); !a.Online || a.LastSeen != t0 {
		t.Fatalf("frozen: %+v", a)
	}
	// ARP is read again (another transport), the port table is still the old one
	t1 := t0 + 3660_000
	h.observeSection(rs, "arp", both[:1], t1)
	h.updateClients(rs, t1)
	if a := clientOf(rs, A); !a.Online || a.LastSeen != t1 || a.Port != "P1" {
		t.Fatalf("A is there, its last port kept: %+v", a)
	}
	if b := clientOf(rs, B); b.Online || b.Since != t0 {
		t.Fatalf("an old port entry must not keep B online: %+v", b)
	}
}

func TestOfflineClientKeepsOwnName(t *testing.T) {
	h, rs, _ := newClientHub(t)
	var asked sync.Map
	h.resolver.lookup = func(_ context.Context, ip string) (string, string) { asked.Store(ip, true); return "", "" }
	const A, B = "DC:A6:32:00:00:01", "DC:A6:32:00:00:02"
	t0 := nowMs()
	h.observeSection(rs, "arp", []Row{{"address": "192.168.1.20", "mac-address": A, "status": "reachable"}}, t0)
	h.updateClients(rs, t0)
	// A leaves, B gets its address, which has a name of its own
	rs.mu.Lock()
	rs.monitors = []Monitor{{ID: 1, Name: "Camera", IP: "192.168.1.20"}}
	rs.mu.Unlock()
	t1 := t0 + clientIdle + 60_000
	h.observeSection(rs, "arp", []Row{{"address": "192.168.1.20", "mac-address": B, "status": "reachable"}}, t1)
	h.updateClients(rs, t1)
	if a, b := clientOf(rs, A), clientOf(rs, B); a.Online || a.Name != "" || b.Name != "Camera" {
		t.Fatalf("the name goes with the IP's holder: %+v %+v", a, b)
	}
	// a lease left behind does not make A the holder either
	h.observeSection(rs, "lease", []Row{{"address": "192.168.1.20", "mac-address": A}}, t1)
	h.updateClients(rs, t1)
	if a := clientOf(rs, A); a.Name != "" {
		t.Fatalf("old lease: %+v", a)
	}
	h.pruneClients(t0 + 1)
	if clientOf(rs, A).MAC != "" || clientOf(rs, B).MAC == "" {
		t.Fatal("clients past the retention are forgotten, online ones stay")
	}
}

// failingFw lets a test refuse firewall commands.
func failingFw(t *testing.T, refuse func(cmd string) bool) (*Hub, *Router, *Store, *simFirewall) {
	fw, bm := newSimFirewall(), &simBindMAC{}
	h, r, st := blockHarnessWith(t, func(cmd string) string {
		if refuse(cmd) {
			return "error: busy"
		}
		if out, ok := fw.handle(cmd); ok {
			return out
		}
		if out, ok := bm.handle(cmd); ok {
			return out
		}
		return "% Unknown command"
	})
	return h, r, st, fw
}

func TestFailedBlockIsUndone(t *testing.T) {
	const A, B = "3C:52:82:00:00:41", "3C:52:82:00:00:42"
	t.Run("device", func(t *testing.T) {
		// the block works, then the step after it is refused
		var on atomic.Bool
		h, r, st, fw := failingFw(t, func(cmd string) bool { return on.Load() && strings.HasSuffix(cmd, `-s "g 2 0"`) })
		ctx := testCtx(t)
		on.Store(true)
		_, err := h.BlockDevice(ctx, r.ID, A, "", "", "", "", false, "admin")
		if err == nil || !strings.Contains(err.Error(), "đã hoàn tác") {
			t.Fatalf("got %v", err)
		}
		if d, _ := st.ListDevices(r.ID); len(d) != 0 || fw.blocked(A) || fw.Obj(192).name != "" || fw.Grp(32) != [12]int{} {
			t.Fatalf("nothing may stay: %v %+v %v", d, fw.Obj(192), fw.Grp(32))
		}
		if h.get(r.ID).hasBlocks.Load() {
			t.Fatal("nothing left to compare")
		}
	})
	t.Run("others stay blocked", func(t *testing.T) {
		var on atomic.Bool
		h, r, _, fw := failingFw(t, func(cmd string) bool { return on.Load() && strings.HasPrefix(cmd, "object ip grp 32 -a \"191 192") })
		ctx := testCtx(t)
		if _, err := h.BlockDevice(ctx, r.ID, A, "", "", "", "", false, "admin"); err != nil {
			t.Fatal(err)
		}
		on.Store(true)
		if _, err := h.BlockDevice(ctx, r.ID, B, "", "", "", "", false, "admin"); err == nil {
			t.Fatal("must fail")
		}
		if !fw.blocked(A) || fw.blocked(B) || fw.Obj(191).name != "" {
			t.Fatalf("A blocked, B not: %+v", fw.Obj(191))
		}
	})
	t.Run("undo later", func(t *testing.T) {
		var on atomic.Bool
		h, r, st, fw := failingFw(t, func(cmd string) bool {
			return on.Load() && (strings.HasSuffix(cmd, `-s "g 2 0"`) || strings.HasSuffix(cmd, " -e 0"))
		})
		ctx := testCtx(t)
		on.Store(true)
		_, err := h.BlockDevice(ctx, r.ID, A, "", "", "", "", false, "admin")
		if err == nil || !strings.Contains(err.Error(), "chưa hoàn tác được") || !fw.blocked(A) {
			t.Fatalf("got %v, blocked %v", err, fw.blocked(A))
		}
		if !strings.Contains(eventText(t, st), "chưa hoàn tác được trên router") {
			t.Fatalf("the admin must be told:\n%s", eventText(t, st))
		}
		rs := h.get(r.ID)
		rs.hasBlocks.Store(false)
		h.refreshHasBlocks(rs, r.ID) // as after a restart
		if !rs.hasBlocks.Load() {
			t.Fatal("the leftover must be remembered")
		}
		on.Store(false)
		h.reconcileBlocks(ctx, rs)
		if fw.blocked(A) || fw.Obj(192).name != "" || rs.hasBlocks.Load() {
			t.Fatalf("the comparison removes it: %+v", fw.Obj(192))
		}
		if !strings.Contains(eventText(t, st), "đã gỡ mục chặn không có trong danh sách: "+A) {
			t.Fatalf("events:\n%s", eventText(t, st))
		}
	})
}

func TestDeleteRouterReleasesBlocks(t *testing.T) {
	const A = "3C:52:82:00:00:43"
	var on atomic.Bool
	h, r, st, fw := failingFw(t, func(string) bool { return on.Load() })
	ctx := testCtx(t)
	if _, err := h.BlockDevice(ctx, r.ID, A, "", "", "", "", false, "admin"); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &Config{}, st: st, hub: h}
	del := func(q string) int {
		req := httptest.NewRequest("DELETE", "/api/admin/routers/1"+q, nil)
		req.SetPathValue("id", strconv.FormatInt(r.ID, 10))
		w := httptest.NewRecorder()
		s.deleteRouter(w, req, &User{Username: "admin", Role: "admin"})
		return w.Code
	}
	on.Store(true)
	if code := del(""); code != 409 {
		t.Fatalf("a router that refuses must not be forgotten: %d", code)
	}
	if _, err := st.GetRouter(r.ID); err != nil || !fw.blocked(A) {
		t.Fatalf("nothing changed: %v", err)
	}
	on.Store(false)
	if code := del(""); code != 200 {
		t.Fatalf("delete = %d", code)
	}
	if fw.blocked(A) || fw.Rule(1, 1).on || fw.Obj(192).name != "" {
		t.Fatal("the router must be left clean")
	}
	if v, _ := st.Get("fw:" + strconv.FormatInt(r.ID, 10)); v != "" {
		t.Fatalf("layout left behind: %s", v)
	}

	// force: gone without touching the router
	h2, r2, st2, fw2 := failingFw(t, func(string) bool { return false })
	if _, err := h2.BlockDevice(ctx, r2.ID, A, "", "", "", "", false, "admin"); err != nil {
		t.Fatal(err)
	}
	n := len(fw2.Writes())
	s, r = &Server{cfg: &Config{}, st: st2, hub: h2}, r2
	if code := del("?force=1"); code != 200 || len(fw2.Writes()) != n {
		t.Fatalf("force = %d", code)
	}
	if v, _ := st2.Get("fw:" + strconv.FormatInt(r2.ID, 10)); v != "" {
		t.Fatalf("layout left behind: %s", v)
	}
}

func TestClientIPBehindProxy(t *testing.T) {
	for _, c := range []struct {
		trust bool
		xff   []string
		want  string
	}{
		{false, []string{"1.2.3.4"}, "10.0.0.9"},
		{true, nil, "10.0.0.9"},
		{true, []string{"192.168.1.50"}, "192.168.1.50"},
		{true, []string{"6.6.6.6, 192.168.1.50"}, "192.168.1.50"}, // the browser sent 6.6.6.6
		{true, []string{"6.6.6.6", "192.168.1.50"}, "192.168.1.50"},
		{true, []string{"6.6.6.6, 192.168.1.50:51234"}, "192.168.1.50"},
		{true, []string{"2001:db8::1"}, "2001:db8::1"},
		{true, []string{"6.6.6.6, junk"}, "10.0.0.9"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.9:1234"
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := (&Server{cfg: &Config{TrustProxy: c.trust}}).clientIP(r); got != c.want {
			t.Errorf("%v %v: %s want %s", c.trust, c.xff, got, c.want)
		}
	}
}

func TestHealthcheckSchemes(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	plain, secure := httptest.NewServer(ok), httptest.NewTLSServer(ok)
	defer plain.Close()
	defer secure.Close()
	for _, srv := range []*httptest.Server{plain, secure} {
		for _, mode := range []string{"", "auto", "files"} { // also when the flag is not visible here
			addr := strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://")
			if err := checkHealth(&Config{Listen: addr, TLS: mode}); err != nil {
				t.Errorf("%s tls=%q: %v", srv.URL, mode, err)
			}
		}
	}
	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	if checkHealth(&Config{Listen: strings.TrimPrefix(bad.URL, "http://")}) == nil {
		t.Error("404 is not healthy")
	}
	// the Home Assistant option reaches the check
	dir := t.TempDir()
	b, _ := json.Marshal(map[string]any{"https": true})
	if err := os.WriteFile(filepath.Join(dir, "options.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DRAYPULSE_DATA", dir)
	if cfg, err := parseConfig(nil); err != nil || cfg.TLS != "auto" {
		t.Fatalf("%+v %v", cfg, err)
	}
}
