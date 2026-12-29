package app

import (
	"context"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestLANLinkTrusted(t *testing.T) {
	allUp := []Iface{{Name: "LAN", Running: true}, {Name: "WAN2"}, {Name: "LAN_PORT1", Running: true, RxBytes: 9}, {Name: "LAN_PORT2", Running: true}}
	if lanLinkTrusted(allUp) {
		t.Fatal("every LAN port up tells nothing")
	}
	if !lanLinkTrusted(append(allUp, Iface{Name: "LAN_PORT3"})) {
		t.Fatal("a port reported down shows the router knows")
	}
	rs := &RState{Ifaces: allUp, Clients: map[string]*Client{}, Sections: map[string][]Row{
		"vlan": {{"id": "1", "enabled": "true", "vid": "2", "ports": "p1,p2", "subnet": "LAN2"}}}}
	vl, _ := rs.vlanViews()
	if len(vl) != 1 || vl[0].PortsUp != 1 || vl[0].Ports[0].Running == nil || vl[0].Ports[1].Running != nil {
		t.Fatalf("%+v", vl)
	}
}

// Vigor2926 plus lists "PVC channel 8-10" with admin status 0.
func TestNoGhostPVC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := map[string]gosnmp.SnmpPDU{oidSysUpTime: pduTicks(1000)}
	add := func(i, name string, admin, oper int) {
		m["1.3.6.1.2.1.2.2.1.2."+i], m["1.3.6.1.2.1.2.2.1.3."+i] = pduStr(name), pduInt(6)
		m["1.3.6.1.2.1.2.2.1.7."+i], m["1.3.6.1.2.1.2.2.1.8."+i] = pduInt(admin), pduInt(oper)
	}
	add("4", "WAN1", 1, 1)
	add("11", "PVC channel 8", 0, 0)
	add("12", "PVC channel 9", 1, 2)
	sim, err := startSimSNMP(ctx, "pub", func() map[string]gosnmp.SnmpPDU { return m })
	if err != nil {
		t.Fatal(err)
	}
	d := newDraytekSource("127.0.0.1", DrayOpts{SNMPVersion: "2c", SNMPPort: sim.Port()}, SNMPSecrets{Community: "pub"}, "", "")
	rows, err := d.Fetch(ctx, "/interface", nil)
	if err != nil || len(rows) != 2 || rows[0]["name"] != "WAN1" || rows[1]["name"] != "PVC channel 9" {
		t.Fatal(rows, err)
	}
}
