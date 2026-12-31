package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

// expectWhole is the simple form of expect: everything received is cleaned and
// searched again for each piece. It defines the right answer and is slow.
// (It also cleans again after a page break, which differs only for an escape
// code with a NUL or backspace inside; the test has none.)
func expectWhole(pieces [][]byte, pats ...*regexp.Regexp) (idx int, before, matched string, pages int) {
	var buf bytes.Buffer
	for {
		text := cleanCLI(buf.String())
		for i, p := range pats {
			if loc := p.FindStringIndex(text); loc != nil {
				return i, text[:loc[0]], text[loc[0]:loc[1]], pages
			}
		}
		if moreRe.MatchString(text) {
			buf.Reset()
			buf.WriteString(moreRe.ReplaceAllString(text, ""))
			pages++
			continue
		}
		if len(pieces) == 0 {
			return -1, text, "", pages
		}
		buf.Write(pieces[0])
		pieces = pieces[1:]
	}
}

// scripted plays the pieces, then hangs up.
func scripted(pieces [][]byte) (*cliConn, *bytes.Buffer) {
	sent := &bytes.Buffer{}
	cc := &cliConn{rw: struct {
		io.Reader
		io.Writer
	}{nil, sent}, readCh: make(chan []byte, len(pieces)), errCh: make(chan error, 1)}
	for _, p := range pieces {
		cc.readCh <- p
	}
	cc.errCh <- errors.New("hết")
	close(cc.readCh)
	return cc, sent
}

func pieces(r *rand.Rand, s string, most int) (out [][]byte) {
	for len(s) > 0 {
		n := min(1+r.Intn(most), len(s))
		out = append(out, []byte(s[:n]))
		s = s[n:]
	}
	return out
}

var testPrompt = regexp.MustCompile(`(?m)^\s*Vigor3912>\s*$`)

func TestExpectSameAsWholeSearch(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	parts := []string{"\r\n", "\n", "\r", "\r\r\n", " ", "  \r\n", "\t", "\b \b", "\x00", "\x1b[2K", "\x1b[0m", "\x1b[1;31m", "Vigor3912>", "Vigor3912> ", "Vigor3912> \r\n",
		"Vigor3912> ip arp status\r\n", "x>", "--- MORE ---", "--More--", "-----\r\n", "----- ", "more", "MORE", "--", "press any key to go on", "Account:", "Account", "Password", ":", " : ", "user name", "Login",
		"10.1.2.3   AA-BB-CC-00-11-22   LAN1\r\n", "tên máy", "\xe1", "\xba", "\r            \r", "\f", "WAN1: up\r\n"}
	sets := [][]*regexp.Regexp{{testPrompt}, {reLoginUser, reLoginPass, rePromptEnd}}
	n, hits, pagers := 8000, 0, 0
	for range n {
		var b strings.Builder
		for range 1 + r.Intn(25) {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		in, pats := pieces(r, b.String(), []int{1, 4, 12, 60}[r.Intn(4)]), sets[r.Intn(2)]
		wi, wb, wm, wp := expectWhole(in, pats...)
		cc, sent := scripted(in)
		i, before, err := cc.expect(context.Background(), time.Minute, pats...)
		if i != wi || before != wb || (i >= 0 && cc.matched != wm) || sent.Len() != wp || (err == nil) != (i >= 0) {
			t.Fatalf("%q\n got %d %q %q, %d pages, %v\nwant %d %q %q, %d pages", in, i, before, cc.matched, sent.Len(), err, wi, wb, wm, wp)
		}
		if i >= 0 {
			hits++
		}
		pagers += wp
	}
	if hits < n/10 || pagers < n/10 {
		t.Fatalf("the cases say little: %d matches, %d pages of %d", hits, pagers, n)
	}
}

func bigTable(rows int) string {
	var b strings.Builder
	b.WriteString("ip arp status\r\n[ARP Table]\r\nIndex  IP Address       MAC Address         HOST ID          Interface VLAN  Port\r\n")
	for i := range rows {
		fmt.Fprintf(&b, "%-6d 10.20.%d.%-8d 02-00-00-00-%02X-%02X   may-tinh-%-7d LAN1  VLAN%d  P%d\r\n", i+1, i/250, i%250+1, i>>8, i&255, i, i%8, i%8+1)
	}
	return b.String() + "\r\nVigor3912> "
}

// The time must grow with the length of the answer, not with its square.
func TestExpectLongAnswer(t *testing.T) {
	took := func(rows int) time.Duration {
		best := time.Hour
		for range 3 {
			in := pieces(rand.New(rand.NewSource(2)), bigTable(rows), 300)
			cc, _ := scripted(in)
			t0 := time.Now()
			i, text, err := cc.expect(context.Background(), time.Minute, testPrompt)
			best = min(best, time.Since(t0))
			if i != 0 || err != nil || strings.Count(text, "may-tinh-") != rows {
				t.Fatal(i, err, len(text))
			}
		}
		return best
	}
	small, big := took(2000), took(16000)
	t.Logf("2000 rows %v, 16000 rows %v", small, big)
	if big > 30*small+50*time.Millisecond { // 8 times the rows; the old search took 64 times as long
		t.Fatalf("2000 rows took %v, 16000 rows %v", small, big)
	}
}

func BenchmarkExpect(b *testing.B) {
	for _, size := range []int{150, 1400} { // bytes per piece
		in := pieces(rand.New(rand.NewSource(3)), bigTable(970), size*2)
		b.Run(fmt.Sprintf("new/%d", size), func(b *testing.B) {
			for b.Loop() {
				cc, _ := scripted(in)
				cc.expect(context.Background(), time.Minute, testPrompt)
			}
		})
		b.Run(fmt.Sprintf("whole/%d", size), func(b *testing.B) {
			for b.Loop() {
				expectWhole(in, testPrompt)
			}
		})
	}
	text := cleanCLI(bigTable(970))
	b.Run("parse", func(b *testing.B) {
		for b.Loop() {
			parseARP(text)
			parseDHCP(text)
		}
	})
}
