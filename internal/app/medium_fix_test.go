package app

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The page prompt of DrayOS may arrive in two pieces; its end must not be
// glued to the next row, which was then lost.
func TestPagePromptInPieces(t *testing.T) {
	row := func(i int) string {
		return fmt.Sprintf("[V]LAN%-4d 192.168.%d.1   255.255.255.0 V   192.168.%d.10   100 192.168.%d.1\r\n", i, i, i, i)
	}
	prompt := "--- MORE" + pagePrompt
	for _, redraw := range []string{"", "\r\n", "\r" + strings.Repeat(" ", len(prompt)) + "\r"} {
		for cut := 1; cut <= len(prompt); cut++ {
			cc, sent := scripted([][]byte{[]byte("show lan\r\n" + row(1) + prompt[:cut]), []byte(prompt[cut:]), []byte(redraw + row(2) + "Vigor3912> ")})
			_, text, err := cc.expect(context.Background(), time.Minute, testPrompt)
			if err != nil || len(parseShowLan(text)) != 2 || strings.Contains(text, "Next Page") || sent.String() != " " {
				t.Fatalf("cut %d redraw %q: %q, sent %q, %v", cut, redraw, text, sent, err)
			}
		}
	}
	// any cut anywhere
	r := rand.New(rand.NewSource(3))
	all := "show lan\r\n" + row(1) + prompt + row(2) + row(3) + prompt + row(4) + "Vigor3912> "
	for range 500 {
		cc, _ := scripted(pieces(r, all, 30))
		_, text, err := cc.expect(context.Background(), time.Minute, testPrompt)
		if err != nil || len(parseShowLan(text)) != 4 {
			t.Fatalf("%q %v", text, err)
		}
	}
}

func TestARPHostLikeInterface(t *testing.T) {
	for _, c := range []struct{ rest, host, iface, vlan, port string }{
		{"USB-PC  LAN1  VLAN0  P9", "USB-PC", "LAN1", "VLAN0", "P9"},
		{"LANTRONIX  LAN1  VLAN0  P9", "LANTRONIX", "LAN1", "VLAN0", "P9"},
		{"WAN-PC  LAN2  VLAN10  P1", "WAN-PC", "LAN2", "VLAN10", "P1"},
		{"LAN1  LAN2  VLAN0  P1", "LAN1", "LAN2", "VLAN0", "P1"},
		{"LAN 5  LAN2  VLAN0  P1", "LAN 5", "LAN2", "VLAN0", "P1"},
		{"wan1  LAN2", "wan1", "LAN2", "", ""},
		{"VPN-SRV  LAN1", "VPN-SRV", "LAN1", "", ""},
		{"LAN1", "", "LAN1", "", ""},
		{"WAN1  ---  --", "", "WAN1", "", ""},
		{"IP_ROUTED_SUBNET  VLAN0  P1", "", "IP_ROUTED_SUBNET", "VLAN0", "P1"},
		{"DMZ  VLAN3  P1", "", "DMZ", "VLAN3", "P1"},
	} {
		rows := parseARP("   2   192.168.1.10   08-00-27-5D-1A-09  " + c.rest)
		if len(rows) != 1 {
			t.Fatalf("%q: %v", c.rest, rows)
		}
		if r := rows[0]; r["host"] != c.host || r["interface"] != c.iface || r["vlan"] != c.vlan || r["port"] != c.port {
			t.Errorf("%q: %v", c.rest, r)
		}
	}
}

func TestRebootNotFromClockOrWrap(t *testing.T) {
	now := nowMs()
	for _, c := range []struct {
		name         string
		prev, uptime float64
		later        int64 // ms on the wall clock
		mono         time.Duration
		reboot       bool
	}{
		{"running", 50000, 50015, 15_000, 15 * time.Second, false},
		{"host clock set forward", 50000, 50015, 3_615_000, 15 * time.Second, false},
		{"32-bit counter starts again", 42949670, 8, 15_000, 15 * time.Second, false},
		{"counter starts again while away", 42949000, 527, 1_200_000, 20 * time.Minute, false},
		{"rebooted", 50000, 40, 60_000, time.Minute, true},
		{"rebooted, now up for longer than before", 300, 1800, 3_600_000, time.Hour, true},
		{"rebooted long before the counter ends", 40000000, 8, 60_000, time.Minute, true},
	} {
		h, rs, st := newClientHub(t)
		rs.mu.Lock()
		rs.Uptime, rs.seenMono = c.prev, time.Now().Add(-c.mono)
		var eff effects
		h.lifecycleEvents(rs, &eff, Row{}, c.uptime, now, now+c.later)
		rs.mu.Unlock()
		h.apply(rs.cfg, eff)
		if got := strings.Contains(eventText(t, st), "khởi động lại"); got != c.reboot {
			t.Errorf("%s: reboot=%v", c.name, got)
		}
	}
}

func TestDHCPFloodOneAlert(t *testing.T) {
	h, rs, st := newClientHub(t)
	rs.mu.Lock()
	rs.Sections["lan"] = []Row{{"name": "LAN1", "network": "192.168.1.0/24"}}
	rs.mu.Unlock()
	h.dhcp.alerted = map[string]int64{"10.9.9.9": nowMs() - dhcpAlertEvery - 1}
	scan := &DHCPScan{}
	for i := range 20 {
		scan.Seen = append(scan.Seen, DHCPSeen{Server: fmt.Sprintf("10.0.0.%d", i+1), Offered: "192.168.1.77"})
	}
	h.dhcpAlerts(scan)
	all := eventText(t, st)
	if strings.Count(all, "DHCP server lạ 10.") != 1 || !strings.Contains(all, "Còn 19 DHCP server lạ khác: 10.0.0.2") {
		t.Fatalf("events:\n%s", all)
	}
	if _, old := h.dhcp.alerted["10.9.9.9"]; old || len(h.dhcp.alerted) != 20 {
		t.Fatalf("old entries must be dropped: %v", h.dhcp.alerted)
	}
}

func TestDHCPOffersCapped(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		b := make([]byte, 1500)
		n, from, err := srv.ReadFrom(b)
		if err != nil {
			return
		}
		for i := range 60 {
			o := append([]byte{}, b[:min(n, 240)]...)
			o[0] = 2
			o = append(o, 53, 1, 2, 54, 4, 10, 0, 0, byte(i+1), 255)
			srv.WriteTo(o, from)
		}
	}()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	offers, err := probeDHCP(context.Background(), c, srv.LocalAddr(), net.HardwareAddr{2, 0, 0, 0, 0, 1}, 3*time.Second)
	if err != nil || len(offers) != maxOffers {
		t.Fatalf("%d offers, %v", len(offers), err)
	}
}

// A new device is often seen in the DHCP table one reading before ARP.
func TestNewDeviceLeaseFirst(t *testing.T) {
	h, rs, st := newClientHub(t)
	now := nowMs()
	old := Row{"address": "192.168.1.5", "mac-address": "00:50:7F:00:00:05", "status": "reachable", "interface": "LAN1"}
	neu := Row{"address": "192.168.1.6", "mac-address": "00:50:7F:00:00:06", "status": "reachable", "interface": "LAN1"}
	read := func(at int64, arp ...Row) {
		h.observeSection(rs, "arp", arp, at)
		h.observeSection(rs, "lease", []Row{{"address": "192.168.1.6", "mac-address": "00:50:7F:00:00:06", "status": "bound"},
			{"address": "192.168.1.5", "mac-address": "00:50:7F:00:00:05", "status": "bound"}}, at)
		h.updateClients(rs, at)
	}
	h.observeSection(rs, "arp", []Row{old}, now)
	h.updateClients(rs, now)
	read(now+60_000, old)
	if strings.Contains(eventText(t, st), "Thiết bị mới") {
		t.Fatal("a lease alone is not a device on the network")
	}
	// it survives a restart of DrayPulse
	rs.mu.Lock()
	rs.Clients = map[string]*Client{}
	if err := h.loadClients(rs); err != nil {
		t.Fatal(err)
	}
	rs.mu.Unlock()
	read(now+120_000, old, neu)
	read(now+180_000, old, neu)
	if all := eventText(t, st); strings.Count(all, "Thiết bị mới") != 1 || !strings.Contains(all, "192.168.1.6") {
		t.Fatalf("events:\n%s", all)
	}
}

func TestMonitorNewAddressStartsAgain(t *testing.T) {
	h, rs, st := newClientHub(t)
	m := &Monitor{RouterID: rs.id, Name: "cam", IP: "192.168.1.50", Kind: "device", Enabled: true, Notify: true}
	if err := st.SaveMonitor(m); err != nil {
		t.Fatal(err)
	}
	h.ReloadMonitors(rs.id)
	now := nowMs()
	ping := func(at int64, addr string, got int) {
		h.observeProbes(rs, map[int64]probeOut{m.ID: {addr: addr, res: PingResult{Sent: 2, Received: got}}}, nil, at)
	}
	ping(now, "192.168.1.50", 0)
	ping(now+30_000, "192.168.1.50", 0)
	h.ReloadMonitors(rs.id) // same address: the state stays
	if rs.Probes[m.ID] == nil || rs.Probes[m.ID].Status != "down" {
		t.Fatalf("%+v", rs.Probes[m.ID])
	}
	m.IP = "192.168.1.60"
	st.SaveMonitor(m)
	h.ReloadMonitors(rs.id)
	ping(now+60_000, "192.168.1.50", 0) // a ping of the old address ends late
	if p := rs.Probes[m.ID]; p != nil && p.Fails > 0 {
		t.Fatalf("%+v", p)
	}
	ping(now+90_000, "192.168.1.60", 2)
	if strings.Contains(eventText(t, st), "hoạt động trở lại") {
		t.Fatalf("events:\n%s", eventText(t, st))
	}
	ping(now+120_000, "192.168.1.60", 0)
	ping(now+150_000, "192.168.1.60", 0)
	if !strings.Contains(eventText(t, st), "cam (192.168.1.60) mất kết nối") {
		t.Fatalf("events:\n%s", eventText(t, st))
	}
}

// slowPing: every device takes until release; WAN checks answer at once.
type slowPing struct {
	Source
	release    chan struct{}
	local, wan atomic.Int32
}

func (s *slowPing) Ping(ctx context.Context, addr, iface string) (PingResult, error) {
	if iface != "" {
		s.wan.Add(1)
		return PingResult{Sent: 2, Received: 2}, nil
	}
	s.local.Add(1)
	select {
	case <-s.release:
	case <-ctx.Done():
	}
	return PingResult{Sent: 2}, ctx.Err()
}

func TestDeadDevicesDoNotHoldTheLoop(t *testing.T) {
	h, rs, st := newClientHub(t)
	for i := range 40 {
		if err := st.SaveMonitor(&Monitor{RouterID: rs.id, Name: fmt.Sprint("d", i), IP: fmt.Sprintf("192.168.1.%d", i+10), Kind: "device", Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	h.ReloadMonitors(rs.id)
	src, run := &slowPing{release: make(chan struct{})}, &probeRun{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		h.startProbes(ctx, rs, src, run)
		h.startProbes(ctx, rs, src, run) // the first round still runs: no second one
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the poll loop waits for the pings")
	}
	for end := time.Now().Add(5 * time.Second); src.local.Load() < probesLocal && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if n := src.local.Load(); n != probesLocal || src.wan.Load() != 2 {
		t.Fatalf("%d local pings at once, %d WAN checks", n, src.wan.Load())
	}
	close(src.release)
	run.wg.Wait()
	if run.busy.Load() || src.local.Load() != 40 {
		t.Fatalf("busy %v, %d pings", run.busy.Load(), src.local.Load())
	}
	rs.mu.RLock()
	n := len(rs.Probes)
	rs.mu.RUnlock()
	if n != 40 {
		t.Fatalf("%d results", n)
	}
	// stopping ends a round that is under way
	src2, run2 := &slowPing{release: make(chan struct{})}, &probeRun{}
	h.startProbes(ctx, rs, src2, run2)
	cancel()
	run2.wg.Wait()
}

func TestLegacyRowsKeptOnFailure(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	fw, bm := newSimFirewall(), &simBindMAC{on: true, entries: []bindEntry{{IP: "192.168.1.70", MAC: blockMAC, Comment: "DrayPulse"}}}
	h, r, st := blockHarnessWith(t, func(cmd string) string {
		if out, ok := fw.handle(cmd); ok {
			return out
		}
		if broken.Load() && strings.HasPrefix(cmd, "ip bindmac del") {
			return "% error: busy"
		}
		if out, ok := bm.handle(cmd); ok {
			return out
		}
		return "% Unknown command"
	})
	ctx, rs := testCtx(t), h.get(r.ID)
	st.AddDevice(r.ID, Device{MAC: fixMAC, ByUser: "admin", At: 1})
	st.AddBlock(r.ID, Block{IP: "192.168.1.70", MAC: fixMAC, ByUser: "admin", At: 1})
	h.refreshHasBlocks(rs, r.ID)
	h.reconcileBlocks(ctx, rs)
	if b, _ := st.ListBlocks(r.ID); len(b) != 1 || strings.Contains(eventText(t, st), "Đã chuyển sang") {
		t.Fatalf("the entry is still on the router: %v\n%s", b, eventText(t, st))
	}
	if _, err := h.UnblockAll(ctx, r.ID, "admin"); err == nil {
		t.Fatal("must say that an entry is left")
	}
	if d, _ := st.ListDevices(r.ID); len(d) != 1 || !fw.blocked(fixMAC) {
		t.Fatalf("a refused unblock-all leaves everything as it was: %v", d)
	}
	broken.Store(false)
	h.reconcileBlocks(ctx, rs)
	if b, _ := st.ListBlocks(r.ID); len(b) != 0 || len(bm.ips()) != 0 || !strings.Contains(eventText(t, st), "Đã chuyển sang") {
		t.Fatalf("the next comparison finishes it: %v %v", b, bm.ips())
	}
}

// Firmware without Bind IP to MAC has nothing to clean.
func TestLegacyNoCommand(t *testing.T) {
	fw := newSimFirewall()
	h, r, st := blockHarnessWith(t, func(cmd string) string {
		if out, ok := fw.handle(cmd); ok {
			return out
		}
		return "% Unknown command"
	})
	mustBlock(t, h, r.ID, fixMAC)
	st.AddBlock(r.ID, Block{IP: "192.168.1.70", MAC: fixMAC, ByUser: "admin", At: 1})
	if n, err := h.UnblockAll(testCtx(t), r.ID, "admin"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if b, _ := st.ListBlocks(r.ID); len(b) != 0 {
		t.Fatal(b)
	}
}

func TestFwUnnamedGroupIsForeign(t *testing.T) {
	for g, refused := range map[int]bool{29: false, 32: true} { // 29 is needed only from the 37th block on
		h, r, _, fw, _ := fwHarness(t)
		fw.mu.Lock()
		fw.grp(g).members[0] = 5
		fw.mu.Unlock()
		_, err := h.BlockDevice(testCtx(t), r.ID, fixMAC, "", "", "", "", false, "admin")
		if (err != nil) != refused || fw.blocked(fixMAC) == refused {
			t.Fatal(g, err)
		}
		if refused && len(fw.Writes()) != 0 {
			t.Fatal(fw.Writes())
		}
		if _, err := h.UnblockAll(testCtx(t), r.ID, "admin"); err != nil {
			t.Fatal(g, err)
		}
		if fw.Grp(g)[0] != 5 {
			t.Fatalf("group %d of the admin was changed: %v", g, fw.Grp(g))
		}
	}
}

func TestOwnHostByMAC(t *testing.T) {
	h, r, _, fw, _ := fwHarness(t)
	old := ownMACs
	ownMACs = func() map[string]bool { return map[string]bool{fixMAC: true} }
	defer func() { ownMACs = old }()
	if _, err := h.BlockDevice(testCtx(t), r.ID, fixMAC, "", "", "", "", false, "admin"); err != errOwnHost {
		t.Fatal(err)
	}
	if _, err := h.BlockClient(testCtx(t), r.ID, "192.168.1.81", fixMAC, "", "", "admin"); err != errOwnHost {
		t.Fatal(err)
	}
	if len(fw.Writes()) != 0 {
		t.Fatal(fw.Writes())
	}
	mustBlock(t, h, r.ID, fixMAC2)
}

func TestSyslogUnknownKeepsNewest(t *testing.T) {
	s := &syslogServer{unknown: map[string]*srcStat{}}
	for i := range maxUnknown + 5 {
		s.noteUnknown(fmt.Sprintf("10.0.0.%d", i), syslogMsg{}, int64(i+1))
	}
	if len(s.unknown) != maxUnknown || s.unknown["10.0.0.0"] != nil || s.unknown[fmt.Sprintf("10.0.0.%d", maxUnknown+4)] == nil {
		t.Fatalf("%d senders", len(s.unknown))
	}
}

func TestAccessLog(t *testing.T) {
	h := newHarness(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	h.call("POST", "/api/setup", map[string]string{"code": "abcd-efgh", "username": "admin", "password": "0123456789"}, nil)
	h.call("POST", "/api/admin/users", map[string]any{"username": "bob", "password": "viewerpass1", "role": "viewer", "routers": []int64{}}, nil)
	h.call("GET", "/api/admin/backup", nil, nil)
	h.call("GET", "/api/overview", nil, nil)
	h.call("POST", "/api/logout", nil, nil)
	h.call("POST", "/api/login", map[string]string{"username": "bob", "password": "wrong-secret"}, nil)
	h.call("POST", "/api/login", map[string]string{"username": "typed-secret", "password": "x"}, nil)
	h.call("POST", "/api/login", map[string]string{"username": "bob", "password": "viewerpass1"}, nil)
	h.call("POST", "/api/admin/users", map[string]any{"username": "eve"}, nil)
	log.SetOutput(os.Stderr)
	got := buf.String()
	for _, want := range []string{`admin từ 127.0.0.1: POST "/api/admin/users" → 200`, `admin từ 127.0.0.1: GET "/api/admin/backup" → 200`, "admin từ 127.0.0.1: đăng xuất",
		"bob từ 127.0.0.1: đăng nhập SAI", "tên không có trong hệ thống từ 127.0.0.1: đăng nhập SAI", "bob từ 127.0.0.1: đăng nhập\n", `bob từ 127.0.0.1: bị từ chối: POST "/api/admin/users"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"0123456789", "viewerpass1", "secret", "overview"} {
		if strings.Contains(got, bad) {
			t.Errorf("must not log %q", bad)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
}

func TestStoreFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	p := filepath.Join(t.TempDir(), "db")
	os.WriteFile(p, nil, 0o644)
	st, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
}

// The 2926 prints "---" in the name column of a device without a name.
func TestDashIsNoName(t *testing.T) {
	arp := parseARP("   2   192.168.1.10   0A-00-27-5D-1A-09  ---  LAN1  VLAN0  P1\n   3   192.168.1.11   0A-00-27-5D-1A-10  a-b  LAN1  VLAN0  P1")
	if len(arp) != 2 || arp[0]["host"] != "" || arp[0]["interface"] != "LAN1" || arp[0]["port"] != "P1" || arp[1]["host"] != "a-b" {
		t.Fatalf("%v", arp)
	}
	if d := parseDHCP("LAN1 :\n  1  192.168.1.10  0A-00-27-5D-1A-09  23:10:00  ---\n"); len(d) != 1 || d[0]["host-name"] != "" {
		t.Fatalf("%v", d)
	}
	// names saved by an older version, also of devices that are away
	h, rs, st := newClientHub(t)
	now := nowMs()
	if err := st.SaveClients(rs.id, []clientRow{
		{"0A:00:27:5D:1A:09", []byte(`{"mac":"0A:00:27:5D:1A:09","ip":"192.168.1.10","host":"---","name":"---","nameSrc":"dhcp"}`), now},
		{"0A:00:27:5D:1A:11", []byte(`{"mac":"0A:00:27:5D:1A:11","ip":"192.168.1.12","host":"---","name":"Kho","nameSrc":"alias"}`), now},
	}); err != nil {
		t.Fatal(err)
	}
	st.SetAlias(rs.id, "0A:00:27:5D:1A:11", "Kho")
	rs.mu.Lock()
	err := h.loadClients(rs)
	rs.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	h.observeSection(rs, "arp", append(arp, Row{"address": "192.168.1.13", "mac-address": "0A:00:27:5D:1A:13", "host": "", "status": "reachable", "interface": "LAN1"}), now)
	h.updateClients(rs, now)
	if c := rs.Clients["0A:00:27:5D:1A:09"]; c.Name != "" || c.Host != "" {
		t.Fatalf("%+v", c)
	}
	if c := rs.Clients["0A:00:27:5D:1A:11"]; c.Name != "Kho" || c.Host != "" {
		t.Fatalf("%+v", c)
	}
	if all := eventText(t, st); strings.Contains(all, "---") || !strings.Contains(all, "Thiết bị mới vào mạng: thiết bị dùng MAC ngẫu nhiên – 192.168.1.13") {
		t.Fatalf("events:\n%s", all)
	}
}

// A Vigor 3912 over SSH removes the page prompt with "\b \b" for each of its
// characters and prints the next row on the same line, often all in one
// packet and without waiting for the key.
func TestPagePromptErased(t *testing.T) {
	const p = "--- MORE ---   ['q': Quit, 'Enter': New Lines, 'Space Bar': Next Page] --- "
	row := func(i int) string {
		return fmt.Sprintf("[X]LAN%-3d 192.168.%d.1    255.255.255.0   V    192.168.%d.10   100  192.168.%d.1   \n\r", i, i, i, i)
	}
	erase := strings.Repeat("\b \b", len(p))
	head := "show lan\r\nThe LAN settings:\n\r" + row(1) + row(2)
	tail := row(3) + row(4) + "\n\rVigor3912> "
	check := func(in [][]byte) {
		t.Helper()
		cc, _ := scripted(in)
		_, text, err := cc.expect(context.Background(), time.Minute, testPrompt)
		if rows := parseShowLan(text); err != nil || len(rows) != 4 || rows[2]["name"] != "LAN3" || rows[2]["gateway"] != "192.168.3.1" || strings.Contains(text, "MORE") {
			t.Fatalf("%q\n%q %v", in, text, err)
		}
	}
	all := head + "\n\r" + p + erase + tail
	for cut := range len(all) { // in two packets, cut anywhere
		check([][]byte{[]byte(all[:cut]), []byte(all[cut:])})
	}
	r := rand.New(rand.NewSource(4))
	for range 2000 {
		check(pieces(r, all, []int{3, 30, 200}[r.Intn(3)]))
	}
	for in, want := range map[string]string{"abc\b \b": "ab ", "abc\bd": "abd", "\b\bx": "x", "máy\b\bay": "may", "a\x00b": "ab"} {
		if got := cleanCLI(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
