package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

const vpnListOut = `Max. LAN_to_LAN profiles: 64

Index   Profile       Active     Status
 1      kho hang                              Enable     Online
 2      tongcty                               Enable     Online
 3      cu                                    Enable     Offline
 4      ???                                   Disable    ---

                                                                              20     ???                                   Disable    ---
`

const vpnRouteOut = `Codes: C - connected, S - static, R - RIP, * - default, ~ - private, B - BGP
*             0.0.0.0/         0.0.0.0 via 203.0.113.1, WAN1
S~       192.168.86.0/   255.255.255.0 via 198.51.100.81, VPN-3
C~       192.168.11.0/   255.255.255.0 is directly connected, LAN1
S~        192.168.2.0/   255.255.255.0 via 198.51.100.87, VPN-1
S      203.0.113.46/ 255.255.255.255 via 203.0.113.46, WAN1
S~       172.18.100.0/   255.255.255.0 via 198.51.100.81, VPN-3
`

func vpnNetOut(ip string) string {
	return "% Network Settings\n\n% My Wan IP             : 0.0.0.0 \n% Remote Gateway IP     : 0.0.0.0 \n% Remote Network IP     : " + ip +
		" \n% Remote Network Mask   : 255.255.255.0 \n% Local Network IP      : 192.168.11.1 \n% Local Network Mask    : 255.255.255.0 \n"
}

func vpnTestSource(t *testing.T, mib map[string]gosnmp.SnmpPDU, list string, cli bool) (*draytekSource, *[]string, context.Context) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	snmp, err := startSimSNMP(ctx, "pub", func() map[string]gosnmp.SnmpPDU { return mib })
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	sim, err := startSimCLI(ctx, "R", "admin", "pw", func(cmd string) string {
		seen = append(seen, cmd)
		switch cmd {
		case "vpn list":
			return list
		case "ip route status":
			return vpnRouteOut
		case "vpn list 1 net":
			return vpnNetOut("192.168.2.2")
		case "vpn list 2 net":
			return vpnNetOut("192.168.86.1")
		}
		return "% Unknown command"
	})
	if err != nil {
		t.Fatal(err)
	}
	o := DrayOpts{SNMPVersion: "2c", SNMPPort: snmp.Port()}
	if cli {
		o.CLI, o.CLIPort = "telnet", sim.Port()
	}
	d := newDraytekSource("127.0.0.1", o, SNMPSecrets{Community: "pub"}, "admin", "pw")
	t.Cleanup(d.Close)
	return d, &seen, ctx
}

// Vigor2926 plus 4.4.3 has no VPN table in SNMP.
func TestVPNFromCLI(t *testing.T) {
	mib := map[string]gosnmp.SnmpPDU{oidSysName: pduStr("R"), oidDTModel: pduStr("Vigor2926 plus")}
	d, seen, ctx := vpnTestSource(t, mib, vpnListOut, true)
	for range 2 {
		rows, err := d.Fetch(ctx, "/ppp/active", nil)
		if err != nil || len(rows) != 2 {
			t.Fatal(rows, err)
		}
		if a := rows[0]; a["name"] != "kho hang (lan2lan)" || a["address"] != "192.168.2.0/24" || a["caller-id"] != "198.51.100.87" {
			t.Fatal(a)
		}
		if b := rows[1]; b["name"] != "tongcty (lan2lan)" || b["address"] != "192.168.86.0/24, 172.18.100.0/24" || b["caller-id"] != "198.51.100.81" {
			t.Fatal(b)
		}
	}
	if n := strings.Count(strings.Join(*seen, "\n"), " net"); n != 2 {
		t.Fatal("profile networks must be cached", *seen)
	}
}

func TestVPNUnknownOrNone(t *testing.T) {
	bare := map[string]gosnmp.SnmpPDU{oidSysName: pduStr("R")}
	d, _, ctx := vpnTestSource(t, bare, "", false)
	if _, err := d.Fetch(ctx, "/ppp/active", nil); err != errNotSupported {
		t.Fatal("no table and no CLI: unknown", err)
	}
	d, _, ctx = vpnTestSource(t, bare, "% Unknown command", true)
	if _, err := d.Fetch(ctx, "/ppp/active", nil); err != errNotSupported {
		t.Fatal("firmware without the command: unknown", err)
	}
	d, _, ctx = vpnTestSource(t, bare, strings.ReplaceAll(vpnListOut, "Online", "Offline"), true)
	if rows, err := d.Fetch(ctx, "/ppp/active", nil); err != nil || rows == nil || len(rows) != 0 {
		t.Fatal("nothing online: empty, not unknown", rows, err)
	}
	// the table exists but nothing is connected: no need for the CLI
	d, seen, ctx := vpnTestSource(t, map[string]gosnmp.SnmpPDU{oidSysName: pduStr("R"), oidDTVPNLan + ".3.1": pduStr("kho (lan2lan)")}, vpnListOut, true)
	if rows, err := d.Fetch(ctx, "/ppp/active", nil); err != nil || rows == nil || len(rows) != 0 || len(*seen) != 0 {
		t.Fatal(rows, err, *seen)
	}
}

func TestVPNCommandsReadOnly(t *testing.T) {
	for _, ok := range []string{"vpn list", "vpn list 1 net", "ip route status"} {
		if !cliCommandAllowed(ok) {
			t.Error("should allow", ok)
		}
	}
	for _, bad := range []string{"vpn list 1 all", "vpn list 1 out", "vpn list 1 in", "vpn l2lDrop", "vpn remote IPsec off", "vpn list 1 net; sys reboot"} {
		if cliWriteCommandAllowed(bad) {
			t.Error("should block", bad)
		}
	}
}
