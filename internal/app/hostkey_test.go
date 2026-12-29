package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// simSSH is a minimal SSH router: password login, shell, echoed commands.
type simSSH struct {
	port   int
	key    atomic.Pointer[ssh.Signer]
	logins atomic.Int32 // passwords received
}

func (s *simSSH) newKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.key.Store(&sg)
	return ssh.FingerprintSHA256(sg.PublicKey())
}

func startSimSSH(t *testing.T) (*simSSH, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &simSSH{port: ln.Addr().(*net.TCPAddr).Port}
	fp := s.newKey(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s, fp
}

func (s *simSSH) serve(c net.Conn) {
	defer c.Close()
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		s.logins.Add(1)
		if string(pw) != "pw" {
			return nil, errors.New("wrong password")
		}
		return nil, nil
	}}
	cfg.AddHostKey(*s.key.Load())
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				r.Reply(true, nil)
			}
		}()
		var line []byte
		b := make([]byte, 1)
		for {
			if _, err := ch.Read(b); err != nil {
				return
			}
			if b[0] != '\n' {
				line = append(line, b[0])
				continue
			}
			cmd := strings.TrimSpace(string(line))
			line = nil
			if cmd == "exit" {
				return
			}
			out := cmd + "\r\n"
			if cmd != "" {
				out += "ok " + cmd + "\r\n"
			}
			ch.Write([]byte(out + "Vigor> "))
		}
	}
}

func TestSSHHostKey(t *testing.T) {
	fastCLITimers(t, time.Minute, 20*time.Millisecond)
	st, err := OpenStore(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	alerts := 0
	keys := newHostKeys(st, func(int64, string) { alerts++ })
	sim, first := startSimSSH(t)
	addr := net.JoinHostPort("127.0.0.1", itoa(uint64(sim.port)))
	run := func(pw string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := newCLIClient(CLIConfig{Proto: "ssh", Host: "127.0.0.1", Port: sim.port, User: "admin", Pass: pw})
		c.keys, c.routerID = keys, 1
		defer c.Close()
		out, err := c.Run(ctx, "sys version")
		if err == nil && out["sys version"] != "ok sys version" {
			t.Fatalf("unexpected output %q", out)
		}
		return err
	}
	// a failed login must not decide which key is trusted
	if err := run("wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if known, _, _ := keys.status(addr); known != "" {
		t.Fatalf("key trusted after a failed login: %s", known)
	}
	for range 2 {
		if err := run("pw"); err != nil {
			t.Fatal(err)
		}
	}
	if known, offered, _ := keys.status(addr); known != first || offered != "" {
		t.Fatalf("known %q offered %q, want %q", known, offered, first)
	}

	second := sim.newKey(t)
	before := sim.logins.Load()
	for range 2 {
		if err := run("pw"); !errors.Is(err, errHostKeyChanged) {
			t.Fatalf("changed key: got %v", err)
		}
	}
	if sim.logins.Load() != before {
		t.Fatal("the password was sent to a router with another key")
	}
	if alerts != 1 {
		t.Fatalf("want one alert per new key, got %d", alerts)
	}
	if err := keys.accept(addr, first); err == nil {
		t.Fatal("accepted a key that is not the offered one")
	}
	if err := keys.accept(addr, second); err != nil {
		t.Fatal(err)
	}
	if err := run("pw"); err != nil {
		t.Fatalf("after accepting the new key: %v", err)
	}
}

// Without a key store nothing is sent at all.
func TestSSHNeedsHostKeyStore(t *testing.T) {
	sim, _ := startSimSSH(t)
	c := newCLIClient(CLIConfig{Proto: "ssh", Host: "127.0.0.1", Port: sim.port, User: "admin", Pass: "pw"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Run(ctx, "sys version"); err == nil || sim.logins.Load() != 0 {
		t.Fatalf("err %v, %d logins", err, sim.logins.Load())
	}
}

func TestSSHHostKeyAPI(t *testing.T) {
	fastCLITimers(t, time.Minute, 20*time.Millisecond)
	sim, first := startSimSSH(t)
	h := newHarness(t)
	h.call("POST", "/api/setup", map[string]string{"code": "ABCD-EFGH", "username": "admin", "password": "0123456789"}, nil)
	rt := &Router{Name: "R", Mode: "pull", Host: "127.0.0.1", Username: "admin", Interval: 300, WANTarget: "8.8.8.8",
		Opts: DrayOpts{SNMPVersion: "off", CLI: "ssh", CLIPort: sim.port}}
	rt.secret = h.srv.box.Seal("pw")
	if err := h.st.SaveRouter(rt); err != nil {
		t.Fatal(err)
	}
	src, err := h.hub.newSource(rt)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := src.cli.Run(ctx, "sys version"); err != nil {
		t.Fatal(err)
	}
	src.Close()
	second := sim.newKey(t)
	if _, err := src.cli.Run(ctx, "sys version"); !errors.Is(err, errHostKeyChanged) {
		t.Fatalf("changed key: got %v", err)
	}
	path := "/api/admin/routers/" + itoa(uint64(rt.ID)) + "/ssh-key"
	var got struct{ Known, Offered string }
	if code := h.call("GET", path, nil, &got); code != 200 || got.Known != first || got.Offered != second {
		t.Fatalf("GET = %d %+v", code, got)
	}
	evs, err := h.st.ListEvents([]int64{rt.ID}, 10)
	if err != nil || len(evs) != 1 || evs[0].Level != "warning" {
		t.Fatalf("events = %+v %v", evs, err)
	}
	if code := h.call("POST", path, map[string]string{"fingerprint": first}, nil); code != 409 {
		t.Fatalf("accepting another key = %d", code)
	}
	if code := h.call("POST", path, map[string]string{"fingerprint": second}, nil); code != 200 {
		t.Fatalf("accept = %d", code)
	}
	if _, err := src.cli.Run(ctx, "sys version"); err != nil {
		t.Fatalf("after accepting: %v", err)
	}
}
