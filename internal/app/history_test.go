package app

import (
	"math"
	"testing"
)

func TestHistoryManyInterfaces(t *testing.T) {
	h := newHarness(t)
	h.call("POST", "/api/setup", map[string]string{"code": "ABCD-EFGH", "username": "admin", "password": "0123456789"}, nil)
	rt := &Router{Name: "R1", Mode: "pull"}
	if err := h.st.SaveRouter(rt); err != nil {
		t.Fatal(err)
	}
	// two one-minute buckets; WAN2 is missing from the second one
	base := nowMs()/60000*60000 - 10*60000
	cpu := 20.0
	for _, x := range []struct {
		at   int64
		data string
	}{
		{base, `{"WAN1":[100,10],"WAN2":[7,3]}`},
		{base + 10000, `{"WAN1":[300,30],"WAN2":[9,5]}`},
		{base + 60000, `{"WAN1":[50,5]}`},
	} {
		if err := h.st.AddSample(rt.ID, x.at, &cpu, nil, []byte(x.data)); err != nil {
			t.Fatal(err)
		}
	}
	var out struct {
		Points []struct {
			T       int64
			CPU, Rx *float64
		}
		Ifaces map[string]struct{ Rx, Tx []*float64 }
	}
	if code := h.call("GET", "/api/routers/"+itoaInt(int(rt.ID))+"/history?hours=1&iface=WAN1&iface=WAN2&iface=WAN1", nil, &out); code != 200 {
		t.Fatalf("history = %d", code)
	}
	is := func(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 0.01 }
	if len(out.Points) != 2 || len(out.Ifaces) != 2 {
		t.Fatalf("points=%d ifaces=%d", len(out.Points), len(out.Ifaces))
	}
	w1, w2 := out.Ifaces["WAN1"], out.Ifaces["WAN2"]
	if len(w1.Rx) != 2 || len(w2.Tx) != 2 {
		t.Fatalf("lists must line up with points: %+v %+v", w1, w2)
	}
	if !is(w1.Rx[0], 200) || !is(w1.Tx[0], 20) || !is(w1.Rx[1], 50) || !is(w2.Rx[0], 8) || w2.Rx[1] != nil {
		t.Fatalf("wrong averages: %+v %+v", w1, w2)
	}
	if !is(out.Points[0].Rx, 200) || !is(out.Points[0].CPU, 20) {
		t.Fatalf("first interface must stay in rx/tx: %+v", out.Points[0])
	}
}
