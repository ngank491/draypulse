package app

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// SSH host keys. DrayTek routers ship self-generated keys and there is no PKI
// to verify them against, so the key is remembered at the first successful
// login and must stay the same (trust on first use). Another key means the
// router was replaced or reset, or somebody else answers on its address: the
// password is not sent until an admin accepts the new key.

type hostKeys struct {
	st    *Store
	alert func(routerID int64, msg string)

	mu      sync.Mutex
	offered map[string]ssh.PublicKey // endpoint → last rejected key
}

func newHostKeys(st *Store, alert func(int64, string)) *hostKeys {
	return &hostKeys{st: st, alert: alert, offered: map[string]ssh.PublicKey{}}
}

func hostKeyID(addr string) string { return "ssh_hostkey/" + strings.ToLower(addr) }

func (k *hostKeys) known(addr string) (ssh.PublicKey, error) {
	v, err := k.st.Get(hostKeyID(addr))
	if err != nil || v == "" {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(b)
}

func (k *hostKeys) save(addr string, key ssh.PublicKey) error {
	return k.st.Set(hostKeyID(addr), base64.StdEncoding.EncodeToString(key.Marshal()))
}

// reject remembers the refused key and alerts once per new key.
func (k *hostKeys) reject(addr string, routerID int64, known, got ssh.PublicKey) error {
	k.mu.Lock()
	old := k.offered[addr]
	k.offered[addr] = got
	k.mu.Unlock()
	if routerID > 0 && k.alert != nil && (old == nil || ssh.FingerprintSHA256(old) != ssh.FingerprintSHA256(got)) {
		k.alert(routerID, "Khoá SSH của router đã đổi ("+ssh.FingerprintSHA256(known)+" → "+ssh.FingerprintSHA256(got)+
			"). DrayPulse ngừng đăng nhập SSH và không gửi mật khẩu. Nếu bạn vừa thay, reset hoặc nâng cấp router, vào Router → Sửa để chấp nhận khoá mới; nếu không, có thể có thiết bị khác đang giả làm router")
	}
	return errHostKeyChanged
}

var errHostKeyChanged = errors.New("SSH: khoá của router đã đổi nên DrayPulse không gửi mật khẩu. Kiểm tra router rồi chấp nhận khoá mới trong Router → Sửa → Telnet/SSH")

// status returns the fingerprints of the trusted and of the refused key.
func (k *hostKeys) status(addr string) (known, offered string, err error) {
	key, err := k.known(addr)
	if err != nil {
		return "", "", err
	}
	if key != nil {
		known = ssh.FingerprintSHA256(key)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if o := k.offered[addr]; o != nil {
		offered = ssh.FingerprintSHA256(o)
	}
	return known, offered, nil
}

// accept trusts the refused key the admin was shown.
func (k *hostKeys) accept(addr, fingerprint string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	o := k.offered[addr]
	if o == nil || ssh.FingerprintSHA256(o) != fingerprint {
		return errors.New("khoá SSH router đưa ra đã khác với khoá đang hiển thị, hãy kiểm tra lại")
	}
	if err := k.save(addr, o); err != nil {
		return err
	}
	delete(k.offered, addr)
	return nil
}

// hostKeyCheck verifies one connection.
type hostKeyCheck struct {
	k        *hostKeys
	addr     string
	routerID int64
	known    ssh.PublicKey // nil: first contact
	got      ssh.PublicKey
	err      error
}

func (k *hostKeys) check(addr string, routerID int64) (*hostKeyCheck, error) {
	if k == nil {
		return nil, errors.New("SSH: thiếu nơi lưu khoá của router")
	}
	known, err := k.known(addr)
	if err != nil {
		return nil, fmt.Errorf("SSH: không đọc được khoá router đã lưu: %w", err)
	}
	return &hostKeyCheck{k: k, addr: addr, routerID: routerID, known: known}, nil
}

func (c *hostKeyCheck) verify(_ string, _ net.Addr, key ssh.PublicKey) error {
	c.got = key
	if c.known != nil && string(c.known.Marshal()) != string(key.Marshal()) {
		c.err = c.k.reject(c.addr, c.routerID, c.known, key)
	}
	return c.err
}

// algorithms puts the type of the known key first, so a router that gains a
// second key (firmware upgrade) is still checked against the known one.
func (c *hostKeyCheck) algorithms(all []string) []string {
	if c.known == nil {
		return all
	}
	first := []string{c.known.Type()}
	if c.known.Type() == ssh.KeyAlgoRSA {
		first = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}
	}
	out := append([]string(nil), first...)
	for _, a := range all {
		if !slicesContains(first, a) {
			out = append(out, a)
		}
	}
	return out
}

// loggedIn remembers the key of a first contact once the login worked. The
// router answering with its known key ends an earlier warning.
func (c *hostKeyCheck) loggedIn() {
	c.k.mu.Lock()
	delete(c.k.offered, c.addr)
	c.k.mu.Unlock()
	if c.known != nil || c.got == nil {
		return
	}
	if err := c.k.save(c.addr, c.got); err != nil {
		log.Printf("lưu khoá SSH của %s: %v", c.addr, err)
	}
}
