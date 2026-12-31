package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const fixMAC, fixMAC2 = "3C:52:82:00:00:41", "3C:52:82:00:00:42"

func mustBlock(t *testing.T, h *Hub, id int64, mac string) {
	t.Helper()
	if _, err := h.BlockDevice(testCtx(t), id, mac, "", "", "", "", false, "admin"); err != nil {
		t.Fatal(err)
	}
}

func setStart(fw *simFirewall, n int) {
	fw.mu.Lock()
	fw.startSet = n
	fw.mu.Unlock()
}

// The admin changes the start filter set: no enabled rule may stay behind in
// the old one, whichever operation comes next.
func TestFwStartSetChanged(t *testing.T) {
	t.Run("comparison", func(t *testing.T) {
		h, r, _, fw, _ := fwHarness(t)
		mustBlock(t, h, r.ID, fixMAC)
		setStart(fw, 2)
		h.reconcileBlocks(testCtx(t), h.get(r.ID))
		if fw.Rule(1, 1).on || !fw.Rule(2, 1).on || !fw.blocked(fixMAC) {
			t.Fatalf("1-1 %+v, 2-1 %+v", fw.Rule(1, 1), fw.Rule(2, 1))
		}
		// and back again
		setStart(fw, 1)
		h.reconcileBlocks(testCtx(t), h.get(r.ID))
		if !fw.Rule(1, 1).on || fw.Rule(2, 1).on || !fw.blocked(fixMAC) {
			t.Fatalf("back: 1-1 %+v, 2-1 %+v", fw.Rule(1, 1), fw.Rule(2, 1))
		}
		n := len(fw.Writes())
		h.reconcileBlocks(testCtx(t), h.get(r.ID))
		if len(fw.Writes()) != n {
			t.Fatalf("in sync must write nothing: %v", fw.Writes()[n:])
		}
	})
	t.Run("unblock all", func(t *testing.T) {
		h, r, _, fw, _ := fwHarness(t)
		mustBlock(t, h, r.ID, fixMAC)
		setStart(fw, 3)
		if _, err := h.UnblockAll(testCtx(t), r.ID, "admin"); err != nil {
			t.Fatal(err)
		}
		if fw.Rule(1, 1).on || fw.Rule(3, 1).on || h.fwLeftovers(r.ID) {
			t.Fatalf("1-1 %+v, 3-1 %+v", fw.Rule(1, 1), fw.Rule(3, 1))
		}
	})
	t.Run("old set saved in flash", func(t *testing.T) {
		h, r, _, fw, _ := fwHarness(t)
		rs := h.get(r.ID)
		mustBlock(t, h, r.ID, fixMAC)
		setStart(fw, 2)
		fw.Save() // the web UI saves when the set is changed, with rule 1-1 on
		h.reconcileBlocks(testCtx(t), rs)
		if err := h.UnblockDevice(testCtx(t), r.ID, fixMAC, "admin"); err != nil {
			t.Fatal(err)
		}
		fw.Reboot()
		rs.blockRecheck.Store(true)
		h.reconcileBlocks(testCtx(t), rs)
		if fw.Rule(1, 1).on || fw.Rule(2, 1).on {
			t.Fatalf("1-1 %+v, 2-1 %+v", fw.Rule(1, 1), fw.Rule(2, 1))
		}
	})
}

// The router restarts with a saved configuration in which a device unblocked
// since is still blocked.
func TestFwOldBlockAfterReboot(t *testing.T) {
	for _, other := range []bool{false, true} {
		h, r, st, fw, _ := fwHarness(t)
		rs := h.get(r.ID)
		if other {
			mustBlock(t, h, r.ID, fixMAC2)
		}
		mustBlock(t, h, r.ID, fixMAC)
		fw.Save()
		if err := h.UnblockDevice(testCtx(t), r.ID, fixMAC, "admin"); err != nil {
			t.Fatal(err)
		}
		h.reconcileBlocks(testCtx(t), rs) // clears the check of DrayPulse's own start
		fw.Reboot()
		if !fw.blocked(fixMAC) {
			t.Fatal("the simulated flash must bring the block back")
		}
		now := nowMs()
		rs.mu.Lock()
		rs.lastReconcile = time.Now()
		rs.Uptime = 90000
		var eff effects
		h.lifecycleEvents(rs, &eff, Row{}, 30, now-60_000, now)
		rs.mu.Unlock()
		h.followTick(testCtx(t), rs, nil, false) // at once, not after 5 minutes
		if fw.blocked(fixMAC) || fw.blocked(fixMAC2) != other {
			t.Fatalf("other=%v: %v %v\n%s", other, fw.blocked(fixMAC), fw.blocked(fixMAC2), eventText(t, st))
		}
		for i := fwObjTop; i > fwObjTop-4; i-- {
			if n := fw.Obj(i).name; strings.HasPrefix(n, "DP-") && n != fwObjName(fwKeyMAC(fixMAC2)) {
				t.Fatalf("object %d left: %s", i, n)
			}
		}
		if rs.blockRecheck.Load() || !strings.Contains(eventText(t, st), "Đối chiếu với router") {
			t.Fatalf("recheck %v\n%s", rs.blockRecheck.Load(), eventText(t, st))
		}
	}
}

// A router DrayPulse never blocked anything on is not touched after a restart.
func TestFwRecheckNeverBlocked(t *testing.T) {
	h, r, _, fw, _ := fwHarness(t)
	rs := h.get(r.ID)
	rs.blockRecheck.Store(true)
	h.reconcileBlocks(testCtx(t), rs)
	if rs.blockRecheck.Load() || len(fw.Writes()) != 0 {
		t.Fatalf("recheck %v writes %v", rs.blockRecheck.Load(), fw.Writes())
	}
}

// Stopping the poll loop must not cut a comparison between two changes, and
// raises no alarm.
func TestFwReconcileCancelled(t *testing.T) {
	for _, midWrite := range []bool{false, true} {
		fw := newSimFirewall()
		var mu sync.Mutex
		var cancel context.CancelFunc
		h, r, st := blockHarnessWith(t, func(cmd string) string {
			mu.Lock()
			if cancel != nil && (strings.HasSuffix(cmd, " -v") != midWrite) {
				cancel()
			}
			mu.Unlock()
			if out, ok := fw.handle(cmd); ok {
				return out
			}
			return "% Unknown command"
		})
		rs := h.get(r.ID)
		mustBlock(t, h, r.ID, fixMAC)
		mustBlock(t, h, r.ID, fixMAC2)
		fw.Reboot() // everything lost: the comparison has to write a lot
		n := len(fw.Writes())
		ctx, c := context.WithCancel(context.Background())
		mu.Lock()
		cancel = c
		mu.Unlock()
		rs.lastReconcile = time.Now()
		h.reconcileBlocks(ctx, rs)
		if ctx.Err() == nil {
			t.Fatal("not cancelled")
		}
		if strings.Contains(eventText(t, st), "Không cập nhật được") {
			t.Fatalf("false alarm:\n%s", eventText(t, st))
		}
		if midWrite && (!fw.blocked(fixMAC) || !fw.blocked(fixMAC2)) {
			t.Fatal("a started change must be completed")
		}
		if !midWrite && (len(fw.Writes()) != n || !rs.lastReconcile.IsZero()) {
			t.Fatal("cancelled while reading: nothing written, compared again soon")
		}
	}
}

func TestSaveLayoutKeepsLoop(t *testing.T) {
	h, r, st, _, _ := fwHarness(t)
	rs := h.get(r.ID)
	done := rs.done
	if err := st.SaveLayout(r.ID, []NodePos{{ID: 0, X: 12, Y: 34}}); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadLayout(r.ID); err != nil {
		t.Fatal(err)
	}
	if rs.done != done || rs.cfg.MapX == nil || *rs.cfg.MapX != 12 || *rs.cfg.MapY != 34 {
		t.Fatal("positions must be taken over without restarting the loop")
	}
}

// Many wrong passwords sent at once get no more guesses than one by one.
func TestLoginParallelGuesses(t *testing.T) {
	h := newHarness(t)
	h.st.CreateUser("admin", hashPassword("right password"), "admin")
	try := func(user, pw string) int {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
		req, _ := http.NewRequest("POST", h.web.URL+"/api/login", bytes.NewReader(b))
		req.Header.Set("X-Requested-With", "draypulse")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	var mu sync.Mutex
	got := map[int]int{}
	var wg sync.WaitGroup
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := try("admin", "wrong password")
			mu.Lock()
			got[c]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	for range 6 { // use up what the parallel round left
		try("admin", "wrong password")
	}
	if got[401] > limUser || got[401]+got[429] != 60 {
		t.Fatalf("answers: %v", got)
	}
	if c := try("admin", "right password"); c != 429 {
		t.Fatalf("locked name: %d", c)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter()
	fail := func(k string, n int) time.Duration {
		if d := l.begin(k, n); d > 0 {
			return d
		}
		l.done(k, n, limFailed)
		return 0
	}
	for i := range limAddr {
		if d := fail("ip|a", limAddr); d > 0 {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if d := fail("ip|a", limAddr); d < 50*time.Second {
		t.Fatalf("an address guessing many names must be locked: %v", d)
	}
	// after the lock one attempt at a time
	l.m["ip|a"].until = time.Time{}
	if l.begin("ip|a", limAddr) != 0 || l.begin("ip|a", limAddr) == 0 {
		t.Fatal("one attempt after a lock")
	}
	l.done("ip|a", limAddr, limVoid)
	if l.m["ip|a"].fails != limAddr {
		t.Fatal("void must not clear the count")
	}
	// a good login forgets the failures and leaves nothing behind
	fail("u", limUser)
	l.begin("u", limUser)
	l.done("u", limUser, limOK)
	if l.m["u"] != nil {
		t.Fatal("entry left")
	}
	if a, b := limiterAddr("2001:db8::1"), limiterAddr("2001:db8::ffff:2"); a != b || limiterAddr("10.0.0.1") != "10.0.0.1" || limiterAddr("::ffff:10.0.0.1") == limiterAddr("::ffff:10.0.0.2") {
		t.Fatalf("addresses: %s %s", a, b)
	}
}

// A slow download outlives the server's write timeout; a stuck one does not.
func TestCopySlow(t *testing.T) {
	data := make([]byte, 24<<20)
	rand.Read(data)
	res := make(chan error, 2)
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res <- copySlow(w, bytes.NewReader(data), time.Second)
	}))
	web.Config.WriteTimeout = 300 * time.Millisecond
	web.Start()
	defer web.Close()
	resp, err := http.Get(web.URL)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	for {
		_, err := io.CopyN(&got, resp.Body, 1<<20)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("cut after %d bytes: %v", got.Len(), err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	resp.Body.Close()
	if !bytes.Equal(got.Bytes(), data) || <-res != nil {
		t.Fatalf("got %d of %d bytes", got.Len(), len(data))
	}
	resp, err = http.Get(web.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("a reader that takes nothing must be given up")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stuck")
	}
}
