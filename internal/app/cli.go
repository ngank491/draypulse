package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---------- DrayTek CLI over Telnet or SSH (read-only commands only) ----------

// CLIConfig describes how to reach the DrayOS command line.
type CLIConfig struct {
	Proto string // "telnet" | "ssh"
	Host  string
	Port  int
	User  string
	Pass  string
}

// cliAllowed is the exact list of commands DrayPulse may ever send. Each one
// only displays information. Prefix matching is deliberately not used: many
// DrayOS commands change settings when given arguments (e.g. "sys name X").
var cliAllowed = map[string]bool{
	"sys version": true, "sys iface": true, "show status": true, "show lan": true, "show statistic": true,
	"wan status": true, "ip arp status": true, "ip dhcpc status": true, "ip route status": true,
	"srv dhcp status": true, "mngt rmtcfg status": true, "sys syslog status": true, "vlan status": true,
	"vpn list":     true,
	"show session": true, "ip session status": true, "ip session show": true, "ip dataflowmonitor status": true,
}

var reCLIPing = regexp.MustCompile(`^ip ping \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} (AUTO|WAN\d{1,2})$`)

// Only the network part of a VPN profile is read: "in", "out" and "all" print
// user names and may print keys.
var reCLIVPNNet = regexp.MustCompile(`^vpn list \d{1,3} net$`)

func cliCommandAllowed(cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	return cliAllowed[cmd] || reCLIPing.MatchString(cmd) || reCLIVPNNet.MatchString(cmd)
}

// cliWriteAllowed are the only configuration changes DrayPulse can make, used
// by client blocking: adding/removing its own Bind IP to MAC entries (always
// the fixed blocking MAC and the comment "DrayPulse"), switching the function
// on/off, and dropping the ARP entry of a released IP (the router keeps it
// pointing at the blocking MAC, which cuts off the next device on that IP).
// "del all", strict mode and ARP flushes are not possible.
var cliWriteAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^ip bindmac show$`),
	regexp.MustCompile(`^ip bindmac (on|off)$`),
	regexp.MustCompile(`^ip bindmac add \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} 02:dd:00:00:00:01 DrayPulse$`),
	regexp.MustCompile(`^ip bindmac del \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`),
	regexp.MustCompile(`^ip arp del \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} LAN$`),
}

func cliWriteCommandAllowed(cmd string) bool {
	if cliCommandAllowed(cmd) {
		return true
	}
	for _, re := range cliWriteAllowed {
		if re.MatchString(cmd) {
			return true
		}
	}
	return false
}

var moreRe = regexp.MustCompile(`(?i)-+\s*more\s*-+.*$|--More--\s*$|press any key.*$`)
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]`)

type cliClient struct {
	cfg CLIConfig
	mu  sync.Mutex // one session at a time per router; DrayOS allows few CLI users
	cc  *cliConn
	// urgent counts blocking transactions waiting for the session: routine
	// reads and pings step aside for them (a router pinging many devices
	// keeps the session busy all the time).
	urgent atomic.Int32

	keys     *hostKeys // SSH only
	routerID int64     // 0 while testing an unsaved router
}

// lockUrgent takes the session ahead of routine commands.
func (c *cliClient) lockUrgent() {
	c.urgent.Add(1)
	c.mu.Lock()
	c.urgent.Add(-1)
}

// lockRoutine takes the session unless a blocking transaction is waiting.
func (c *cliClient) lockRoutine(ctx context.Context) error {
	for {
		if c.urgent.Load() == 0 {
			c.mu.Lock()
			if c.urgent.Load() == 0 {
				return nil
			}
			c.mu.Unlock() // a transaction arrived meanwhile: let it go first
		}
		select {
		case <-ctx.Done():
			return errors.New("CLI router không phản hồi (timeout)")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func newCLIClient(cfg CLIConfig) *cliClient {
	if cfg.Port == 0 {
		if cfg.Proto == "ssh" {
			cfg.Port = 22
		} else {
			cfg.Port = 23
		}
	}
	return &cliClient{cfg: cfg}
}

// cliConn is the byte stream of an interactive CLI session.
type cliConn struct {
	raw     net.Conn
	prompt  *regexp.Regexp // learned at login
	lastUse time.Time
	rw      io.ReadWriter
	closeFn func()
	in      cliInput
	readCh  chan []byte
	errCh   chan error
	telnet  bool
	matched string // text matched by the last expect
	echo    bool   // the router echoes commands: an answer must contain its command
}

// drain discards output that arrives until the router has been quiet for
// quiet (at most max). DrayOS prints a second prompt after an SSH login; read
// as the answer to the first command, it shifted every later answer by one
// command (the first got nothing, ARP read as DHCP, pings read as empty).
func (cc *cliConn) drain(quiet, max time.Duration) {
	end := time.NewTimer(max)
	defer end.Stop()
	for {
		q := time.NewTimer(quiet)
		select {
		case b, ok := <-cc.readCh:
			q.Stop()
			if !ok {
				return
			}
			if cc.telnet {
				cc.telnetFilter(b) // still answer option negotiation
			}
		case <-q.C:
			return
		case <-end.C:
			q.Stop()
			return
		}
	}
}

// echoed: the command line appears in the text before the prompt.
func echoed(text, cmd string) bool {
	c := strings.TrimSpace(cmd)
	for _, l := range strings.SplitN(strings.TrimLeft(text, "\n "), "\n", 3) {
		if strings.Contains(l, c) {
			return true
		}
	}
	return false
}

// learnPrompt turns the prompt seen after login ("Vigor2927> ") into an exact
// pattern, so command output containing ">" cannot end a read early.
func (cc *cliConn) learnPrompt() *regexp.Regexp {
	name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(cc.matched), ">"))
	return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `>\s*$`)
}

// errCLIBusy: every Telnet/SSH slot of the router is taken. DrayOS then prints
// "No connection is available now. Try again later!" instead of a login (or an
// SSH version line) and hangs up.
var errCLIBusy = errors.New("router đã hết phiên Telnet/SSH (“No connection is available now”) – phiên cũ chưa được router giải phóng, thử lại sau")

var reCLIBusy = regexp.MustCompile(`(?i)no connection is available`)

// peekConn replays bytes read ahead from a connection.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// sshBusyCheck reads the first bytes of an SSH connection: a server with a
// free slot starts with "SSH-", a full DrayOS prints its busy banner.
func sshBusyCheck(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReader(conn)
	head, err := br.Peek(4)
	if err == nil && string(head) == "SSH-" {
		return peekConn{conn, br}, nil
	}
	more, _ := br.Peek(br.Buffered())
	if br.Buffered() < 80 {
		more, _ = br.Peek(80) // the banner is short and followed by a hang-up
	}
	if reCLIBusy.Match(more) || reCLIBusy.Match(head) {
		return nil, errCLIBusy
	}
	if err != nil {
		return nil, fmt.Errorf("SSH: router không gửi lời chào SSH (%v)", err)
	}
	return peekConn{conn, br}, nil
}

func (c *cliClient) addr() string {
	return net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
}

func (c *cliClient) dial(ctx context.Context) (*cliConn, error) {
	addr := c.addr()
	d := net.Dialer{Timeout: 8 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, friendlyCLIErr(err)
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if c.cfg.Proto == "ssh" {
		pc, err := sshBusyCheck(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		conn = pc
	}
	if c.cfg.Proto != "ssh" {
		cc := &cliConn{raw: conn, rw: conn, closeFn: func() { conn.Close() }, telnet: true}
		cc.startReader()
		return cc, nil
	}
	check, err := c.keys.check(addr, c.routerID)
	if err != nil {
		conn.Close()
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User: c.cfg.User,
		Auth: []ssh.AuthMethod{ssh.Password(c.cfg.Pass), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range qs {
				ans[i] = c.cfg.Pass
			}
			return ans, nil
		})},
		HostKeyCallback: check.verify,
		Timeout:         8 * time.Second,
	}
	// Older DrayOS builds only offer legacy algorithms; allow them (read-only use).
	cfg.KeyExchanges = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha256"}
	cfg.Ciphers = []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
		"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "3des-cbc"}
	cfg.HostKeyAlgorithms = check.algorithms([]string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"})
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if check.err != nil {
			return nil, check.err
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, errors.New("SSH: sai user hoặc mật khẩu router")
		}
		return nil, fmt.Errorf("SSH: %v", err)
	}
	check.loggedIn()
	client := ssh.NewClient(sc, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("SSH: %v", err)
	}
	in, _ := sess.StdinPipe()
	out, _ := sess.StdoutPipe()
	sess.RequestPty("vt100", 200, 512, ssh.TerminalModes{ssh.ECHO: 0})
	if err := sess.Shell(); err != nil {
		client.Close()
		return nil, fmt.Errorf("SSH shell: %v", err)
	}
	cc := &cliConn{raw: conn, rw: struct {
		io.Reader
		io.Writer
	}{out, in}, closeFn: func() { sess.Close(); client.Close() }}
	cc.startReader()
	return cc, nil
}

func friendlyCLIErr(err error) error {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("CLI router không phản hồi (timeout)")
	case strings.Contains(err.Error(), "connection refused"):
		return errors.New("router từ chối Telnet/SSH (dịch vụ chưa bật hoặc sai cổng, xem System Maintenance → Management)")
	case strings.Contains(err.Error(), "no route to host"), strings.Contains(err.Error(), "network is unreachable"):
		return errors.New("không có đường tới router")
	}
	return err
}

func (cc *cliConn) startReader() {
	cc.readCh, cc.errCh = make(chan []byte, 64), make(chan error, 1)
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := cc.rw.Read(b)
			if n > 0 {
				cc.readCh <- append([]byte(nil), b[:n]...)
			}
			if err != nil {
				cc.errCh <- err
				close(cc.readCh)
				return
			}
		}
	}()
}

func (cc *cliConn) close() { cc.closeFn() }

// shutdown logs out and waits (briefly) until the router hangs up. DrayOS
// frees the CLI slot only when its side of the session ends; dropping the
// connection without waiting leaves half-closed sessions that fill all slots.
func (cc *cliConn) shutdown() {
	cc.raw.SetDeadline(time.Now().Add(cliExitWait + time.Second))
	cc.write("exit\r\n")
	t := time.NewTimer(cliExitWait)
	defer t.Stop()
	for {
		select {
		case _, ok := <-cc.readCh:
			if ok {
				continue
			}
		case <-t.C:
		}
		cc.close()
		return
	}
}

func (cc *cliConn) write(s string) error {
	_, err := cc.rw.Write([]byte(s))
	return err
}

// telnetFilter strips IAC sequences and answers option negotiation:
// we refuse everything except the server echoing / suppress-go-ahead.
func (cc *cliConn) telnetFilter(b []byte) []byte {
	const iac, will, wont, do, dont, sb, se = 255, 251, 252, 253, 254, 250, 240
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != iac {
			out = append(out, b[i])
			continue
		}
		if i+1 >= len(b) {
			break
		}
		switch cmd := b[i+1]; cmd {
		case iac:
			out = append(out, iac)
			i++
		case will, wont, do, dont:
			if i+2 >= len(b) {
				i = len(b)
				break
			}
			opt := b[i+2]
			var reply byte
			switch cmd {
			case will:
				reply = dont
				if opt == 1 || opt == 3 { // ECHO, SGA
					reply = do
				}
			case do:
				reply = wont
				if opt == 3 {
					reply = will
				}
			}
			if reply != 0 {
				cc.rw.Write([]byte{iac, reply, opt})
			}
			i += 2
		case sb:
			j := i + 2
			for j+1 < len(b) && !(b[j] == iac && b[j+1] == se) {
				j++
			}
			i = j + 1
		default:
			i++
		}
	}
	return out
}

// cliInput is the output received so far. A long answer (the ARP and DHCP tables
// of a big router) arrives in hundreds of pieces; cleaning and searching all
// of it again for each piece took seconds of CPU time per minute. Complete
// lines are therefore cleaned once, and a search starts at the last lines that
// were searched before.
type cliInput struct {
	lines []byte // complete lines, cleaned
	part  []byte // the unfinished last line, as received
	from  int    // offset in lines (a line start) where the next search begins

	// rest is what is still to come of a page prompt that arrived in pieces,
	// expected at part[restAt:]. It must not end up in front of the next row.
	rest   string
	restAt int
}

// pagePrompt follows "--- MORE" on DrayOS.
const pagePrompt = " ---   ['q': Quit, 'Enter': New Lines, 'Space Bar': Next Page] ---"

var reMoreTail = regexp.MustCompile(`(?i)-\s*more(\s*-+.*)$`)

// restOfPrompt is the missing end of a page prompt, "" when it is complete or
// not one that is known.
func restOfPrompt(text string) string {
	if m := reMoreTail.FindStringSubmatch(text); m != nil && strings.HasPrefix(pagePrompt, m[1]) {
		return pagePrompt[len(m[1]):]
	}
	return ""
}

func (t *cliInput) dropRest() {
	if t.rest == "" {
		return
	}
	switch got := string(t.part[t.restAt:]); {
	case strings.HasPrefix(got, t.rest):
		t.part = append(t.part[:t.restAt], got[len(t.rest):]...)
		t.rest = ""
	case !strings.HasPrefix(t.rest, got):
		t.rest = "" // something else came
	}
}

func (t *cliInput) reset() { *t = cliInput{} }

func (t *cliInput) add(b []byte) {
	t.part = append(t.part, b...)
	t.dropRest()
	if i := bytes.LastIndexByte(t.part, '\n'); i >= 0 {
		t.lines = append(t.lines, cleanCLI(string(t.part[:i+1]))...)
		t.part = append(t.part[:0], t.part[i+1:]...)
	}
}

// tail is the cleaned text from t.from on.
func (t *cliInput) tail() string { return string(t.lines[t.from:]) + cleanCLI(string(t.part)) }

func (t *cliInput) replaceTail(s string) {
	i := strings.LastIndexByte(s, '\n') + 1
	t.lines = append(t.lines[:t.from], s[:i]...)
	t.part = append(t.part[:0], s[i:]...)
	t.from = min(t.from, t.lastTexts()) // lines may have become blank
}

// lastTexts is the start of the last two complete lines with text. The
// patterns skip white space, so a match can begin that far back.
func (t *cliInput) lastTexts() int {
	end := len(t.lines)
	for texts := 0; end > 0 && texts < 2; {
		start := bytes.LastIndexByte(t.lines[:end-1], '\n') + 1
		if len(bytes.TrimSpace(t.lines[start:end])) > 0 {
			texts++
		}
		end = start
	}
	return end
}

// searched: the text so far has no match, the next search can skip it.
func (t *cliInput) searched() { t.from = max(t.from, t.lastTexts()) }

// expect reads until one of the patterns matches the accumulated text.
// It returns the index of the pattern and the text before the match.
func (cc *cliConn) expect(ctx context.Context, timeout time.Duration, pats ...*regexp.Regexp) (int, string, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	in := &cc.in
	in.from = 0 // these patterns have not seen the text yet
	all := func() string { in.from = 0; return in.tail() }
	for {
		text := in.tail()
		for i, p := range pats {
			if loc := p.FindStringIndex(text); loc != nil {
				before := string(in.lines[:in.from]) + text[:loc[0]]
				cc.matched = text[loc[0]:loc[1]]
				in.reset()
				return i, before, nil
			}
		}
		if moreRe.MatchString(text) { // pager: ask for the next page and keep the text
			in.replaceTail(moreRe.ReplaceAllString(text, ""))
			in.rest, in.restAt = restOfPrompt(text), len(in.part)
			cc.write(" ")
			continue
		}
		in.searched()
		if len(in.lines)+len(in.part) > 4<<20 {
			return -1, "", errors.New("CLI trả về quá nhiều dữ liệu")
		}
		select {
		case <-ctx.Done():
			return -1, "", errors.New("CLI router không phản hồi (timeout)")
		case <-t.C:
			return -1, all(), errors.New("CLI router không phản hồi (timeout)")
		case b, ok := <-cc.readCh:
			if !ok {
				err := <-cc.errCh
				if err == io.EOF {
					err = errors.New("router đóng phiên CLI")
				}
				return -1, all(), err
			}
			if cc.telnet {
				b = cc.telnetFilter(b)
			}
			in.add(b)
		}
	}
}

func cleanCLI(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	// a lone \r is used to redraw lines: keep the last version of the line
	var b strings.Builder
	for i, line := range strings.Split(s, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		if k := strings.LastIndex(strings.TrimRight(line, "\r"), "\r"); k >= 0 {
			line = line[k+1:]
		}
		b.WriteString(backspaces(strings.ReplaceAll(strings.TrimRight(line, "\r"), "\x00", "")))
	}
	return b.String()
}

// backspaces shows a line as a terminal does: \b moves back and the next
// character replaces what is there. DrayOS takes its page prompt away with
// "\b \b" for each character and prints the next row in its place.
func backspaces(line string) string {
	if !strings.Contains(line, "\b") {
		return line
	}
	var out []rune
	at := 0
	for _, r := range line {
		switch {
		case r == '\b':
			at = max(at-1, 0)
			continue
		case at < len(out):
			out[at] = r
		default:
			out = append(out, r)
		}
		at++
	}
	return string(out)
}

var (
	reLoginUser = regexp.MustCompile(`(?i)(account|login|user ?name)\s*:\s*$`)
	reLoginPass = regexp.MustCompile(`(?i)password\s*:\s*$`)
	reLoginFail = regexp.MustCompile(`(?i)(fail|incorrect|invalid|denied|locked|too many)`)
	// DrayOS prompt: "DrayTek> ", "Vigor2927>  ", or a bare "> " on some builds
	rePromptEnd = regexp.MustCompile(`(?m)^\s*[\w.\-]{0,64}>\s*$`)
)

// login drives the Telnet (or SSH-shell) login dialog up to the first prompt.
func (cc *cliConn) login(ctx context.Context, user, pass string, proto string) error {
	if proto == "ssh" {
		// Already authenticated: some builds still print a banner and wait.
		cc.write("\r\n")
		_, _, err := cc.expect(ctx, 10*time.Second, rePromptEnd)
		if err == nil {
			cc.prompt = cc.learnPrompt()
			cc.drain(cliSettle, 2*time.Second) // the prompt answering our "\r\n"
		}
		return err
	}
	sentUser, sentPass := false, false
	for range 6 {
		i, text, err := cc.expect(ctx, 10*time.Second, reLoginUser, reLoginPass, rePromptEnd)
		if err != nil {
			if reCLIBusy.MatchString(text) {
				return errCLIBusy
			}
			return err
		}
		switch i {
		case 0:
			if sentUser && reLoginFail.MatchString(text) {
				return errors.New("Telnet: sai user hoặc mật khẩu router")
			}
			if sentPass {
				return errors.New("Telnet: sai user hoặc mật khẩu router")
			}
			cc.write(user + "\r\n")
			sentUser = true
		case 1:
			if sentPass {
				return errors.New("Telnet: sai user hoặc mật khẩu router")
			}
			cc.write(pass + "\r\n")
			sentPass = true
		case 2:
			if sentPass && reLoginFail.MatchString(text) && !strings.Contains(strings.ToLower(text), "last login") {
				return errors.New("Telnet: đăng nhập bị từ chối: " + firstLine(text))
			}
			cc.prompt = cc.learnPrompt()
			cc.drain(cliSettle, 2*time.Second)
			return nil
		}
	}
	return errors.New("Telnet: không qua được bước đăng nhập")
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// Run executes read-only commands and returns each output. The session is
// kept open while it is in use (DrayOS logs every login), closed cleanly once
// idle, and re-opened on error.
func (c *cliClient) Run(ctx context.Context, cmds ...string) (map[string]string, error) {
	for _, cmd := range cmds {
		if !cliCommandAllowed(cmd) {
			return nil, fmt.Errorf("lệnh CLI không nằm trong danh sách chỉ-đọc: %q", cmd)
		}
	}
	return c.run(ctx, cmds)
}

// RunWrite also allows the fixed configuration commands of MAC blocking.
func (c *cliClient) RunWrite(ctx context.Context, cmds ...string) (map[string]string, error) {
	for _, cmd := range cmds {
		if !cliWriteCommandAllowed(cmd) {
			return nil, fmt.Errorf("lệnh CLI không được phép: %q", cmd)
		}
	}
	return c.run(ctx, cmds)
}

func (c *cliClient) run(ctx context.Context, cmds []string) (map[string]string, error) {
	if err := c.lockRoutine(ctx); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	return c.runHeld(ctx, cmds)
}

// runHeld is run for a caller that already holds c.mu (a blocking
// transaction keeps the session for all of its commands).
func (c *cliClient) runHeld(ctx context.Context, cmds []string) (map[string]string, error) {
	if c.cc != nil && time.Since(c.cc.lastUse) > cliIdle {
		c.closeLocked() // log out before the router drops the idle session itself
	}
	reused := c.cc != nil
	out, err := c.runLocked(ctx, cmds)
	if err != nil && reused && ctx.Err() == nil {
		c.closeLocked() // stale session (router timed it out): retry once
		out, err = c.runLocked(ctx, cmds)
	}
	if err != nil {
		c.closeLocked()
	}
	return out, err
}

// cliIdle is how long an unused session is kept. Vigor 3912S/2926 drop an
// idle SSH session after about 16–20 s and free its slot a moment later, so
// DrayPulse logs out well before that instead of reusing a dead session.
var cliIdle = 10 * time.Second

// cliExitWait bounds the wait for the router to hang up after "exit".
var cliExitWait = 2 * time.Second

// cliBusyWait is the pause before trying again when all CLI slots are taken
// (a session that just ended is freed by DrayOS within about a second).
var cliBusyWait = 1500 * time.Millisecond

func (c *cliClient) runLocked(ctx context.Context, cmds []string) (map[string]string, error) {
	if c.cc == nil {
		cc, err := c.open(ctx)
		if err != nil {
			return nil, err
		}
		c.cc = cc
	}
	cc := c.cc
	out := map[string]string{}
	for _, cmd := range cmds {
		wait := 15 * time.Second
		if strings.HasPrefix(cmd, "ip ping") || strings.HasPrefix(cmd, "ping") {
			wait = 25 * time.Second
		}
		cc.raw.SetDeadline(time.Now().Add(wait + 5*time.Second))
		cc.drain(20*time.Millisecond, 500*time.Millisecond) // nothing may be pending before a command
		cc.in.reset()
		if err := cc.write(cmd + "\r\n"); err != nil {
			return out, err
		}
		text, err := cc.answer(ctx, wait, cmd)
		if err != nil {
			return out, err
		}
		out[cmd] = stripEcho(text, cmd)
	}
	cc.lastUse = time.Now()
	return out, nil
}

// cliSettle is how long the router must stay quiet after login.
var cliSettle = 300 * time.Millisecond

// answer reads up to the prompt. Once the router is known to echo commands,
// a prompt seen before the echo is stale and skipped.
func (cc *cliConn) answer(ctx context.Context, wait time.Duration, cmd string) (string, error) {
	deadline := time.Now().Add(wait)
	var text string
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return text, errors.New("CLI router không phản hồi (timeout)")
		}
		_, t, err := cc.expect(ctx, left, cc.prompt)
		if err != nil {
			return t, err
		}
		text += t
		if echoed(text, cmd) {
			cc.echo = true
			return text, nil
		}
		if !cc.echo {
			if strings.TrimSpace(text) != "" {
				return text, nil // router without echo: take the answer as it is
			}
			// an empty answer before any echo was seen may be a stray prompt:
			// give the real answer a moment to arrive
			_, more, err := cc.expect(ctx, min(cliStrayWait, time.Until(deadline)), cc.prompt)
			if err != nil {
				return text, nil // nothing more: the answer really was empty
			}
			if echoed(more, cmd) {
				cc.echo = true
			}
			return more, nil
		}
		text = "" // a stray prompt and stale output: keep reading for this command
	}
}

// cliStrayWait bounds the wait for a real answer after an empty one.
var cliStrayWait = 1500 * time.Millisecond

// Close ends the kept session, if any.
func (c *cliClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

func (c *cliClient) closeLocked() {
	if c.cc != nil {
		c.cc.shutdown()
		c.cc = nil
	}
}

// open dials and logs in. When the router has no free slot, it waits a
// little and tries again (twice), as the slot of a session that just ended
// is released shortly after.
func (c *cliClient) open(ctx context.Context) (*cliConn, error) {
	for attempt := 0; ; attempt++ {
		cc, err := c.dial(ctx)
		if err == nil {
			if err = cc.login(ctx, c.cfg.User, c.cfg.Pass, c.cfg.Proto); err == nil {
				return cc, nil
			}
			cc.close()
		}
		if !errors.Is(err, errCLIBusy) || attempt >= 2 {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(cliBusyWait * time.Duration(attempt+1)):
		}
	}
}

// stripEcho removes the echoed command line from the start of the output.
func stripEcho(text, cmd string) string {
	text = strings.TrimLeft(text, "\n ")
	if i := strings.Index(text, "\n"); i >= 0 && strings.Contains(text[:i], strings.TrimSpace(cmd)) {
		text = text[i+1:]
	} else if strings.TrimSpace(text) == strings.TrimSpace(cmd) {
		text = ""
	}
	return strings.TrimRight(text, "\n ")
}
