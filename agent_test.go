package main

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestReplayIntegers(t *testing.T) {
	devs := devices("walks")
	want := map[string]struct {
		oid string
		val int64
	}{
		"raritan-px3": {"1.3.6.1.4.1.13742.6.5.4.3.1.4.1.1.1", 457},
		"panduit-e42": {"1.3.6.1.4.1.19536.16.1.6.2.1.3.1.1", 2300},
		"panduit-p36": {"1.3.6.1.4.1.19536.10.1.2.1.1.5.1", 6917},
		"geist-imd3":  {"1.3.6.1.4.1.21239.5.2.3.2.1.4.1", 2313},
	}
	for _, d := range devs {
		st, err := loadDevice(d)
		if err != nil {
			t.Fatal(err)
		}
		exp, ok := want[d.name]
		if !ok {
			t.Fatalf("missing expectation for %s", d.name)
		}
		n, err := mustGetInt(st, exp.oid)
		if err != nil {
			t.Fatal(d.name, err)
		}
		if n != exp.val {
			t.Fatalf("%s %s = %d, want %d", d.name, exp.oid, n, exp.val)
		}
		conn, err := listen("127.0.0.1:0", "public", st)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		host, port, err := splitHostPort(conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		g := &gosnmp.GoSNMP{
			Target:    host,
			Port:      port,
			Community: "public",
			Version:   gosnmp.Version2c,
			Timeout:   2 * time.Second,
			Retries:   1,
		}
		if err := g.Connect(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Conn.Close() })
		pkt, err := g.Get([]string{exp.oid})
		if err != nil {
			t.Fatal(d.name, err)
		}
		if len(pkt.Variables) != 1 {
			t.Fatalf("%s vars %d", d.name, len(pkt.Variables))
		}
		got, ok := pduInt(pkt.Variables[0])
		if !ok || got != exp.val {
			t.Fatalf("%s Get = %v (%T), want %d", d.name, pkt.Variables[0].Value, pkt.Variables[0].Value, exp.val)
		}
	}
}

func splitHostPort(addr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, err
	}
	return host, uint16(port), nil
}

func TestClassifyWalkValues(t *testing.T) {
	seq := classify("1.3.6.1.4.1.13742.6.3.2.2.1.39.1", "1,2,3,36")
	if seq.kind != kindString || seq.text != "1,2,3,36" {
		t.Fatalf("powerup sequence: %+v", seq)
	}
	src := classify("1.3.6.1.4.1.13742.6.3.4.3.1.10.1.1", "1.3.6.1.4.1.13742.6.3.3.3.1.2.1.1")
	if src.kind != kindOID || src.text != "1.3.6.1.4.1.13742.6.3.3.3.1.2.1.1" {
		t.Fatalf("power source: %+v", src)
	}
	n := classify("1.3.6.1.2.1", "317")
	if n.kind != kindInt || n.num != 317 {
		t.Fatalf("integer: %+v", n)
	}
	ver := classify("1.3.6.1.4.1.19536.16.1.2.1.1.7.1", "1.0.12")
	if ver.kind != kindString || ver.text != "1.0.12" {
		t.Fatalf("version: %+v", ver)
	}
}

func TestDecodeOID(t *testing.T) {
	got, err := decodeOID([]byte{0x2b, 0x06, 0x01})
	if err != nil || got != "1.3.6.1" {
		t.Fatalf("1.3.6.1: %s %v", got, err)
	}
	got, err = decodeOID([]byte{0x78})
	if err != nil || got != "2.40" {
		t.Fatalf("2.40: %s %v", got, err)
	}
	if _, err := decodeOID([]byte{0x2b, 0x81}); err == nil {
		t.Fatal("unterminated subidentifier")
	}
	// 2^32-1 is five base-128 bytes and must still decode.
	got, err = decodeOID([]byte{0x2b, 0x8f, 0xff, 0xff, 0xff, 0x7f})
	if err != nil || got != "1.3.4294967295" {
		t.Fatalf("five-byte subidentifier: %s %v", got, err)
	}
	if _, err := decodeOID([]byte{0x2b, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00}); err == nil {
		t.Fatal("six-byte subidentifier")
	}
}

func TestSkipBelowInt32(t *testing.T) {
	s, err := newStore([]rawValue{{oid: "1.3.6.1.2.1", kind: kindInt, num: math.MinInt32 - 1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.items) != 0 {
		t.Fatalf("loaded %d items", len(s.items))
	}
	s, err = newStore([]rawValue{{oid: "1.3.6.1.2.1", kind: kindInt, num: math.MaxUint32}})
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := s.get("1.3.6.1.2.1")
	if !ok || pdu.Type != gosnmp.Gauge32 || pdu.Value != uint32(math.MaxUint32) {
		t.Fatalf("gauge: ok=%v %+v", ok, pdu)
	}
}

func TestSplitHostPort(t *testing.T) {
	if _, _, err := splitHostPort("127.0.0.1:nope"); err == nil {
		t.Fatal("invalid port returned nil error")
	}
}

func TestBulkHonorsMaxRep(t *testing.T) {
	var vals []rawValue
	for i := 1; i <= 30; i++ {
		vals = append(vals, rawValue{oid: fmt.Sprintf("1.3.6.1.2.%d", i), kind: kindInt, num: int64(i)})
	}
	s, err := newStore(vals)
	if err != nil {
		t.Fatal(err)
	}
	if out := bulk(s, []string{"1.3.6.1.2"}, 0, 30); len(out) != 30 {
		t.Fatalf("maxRep 30 returned %d", len(out))
	}

	s, err = newStore([]rawValue{
		{oid: "1.1.1", kind: kindInt, num: 1},
		{oid: "1.1.2", kind: kindInt, num: 1},
		{oid: "1.1.3", kind: kindInt, num: 1},
		{oid: "1.9.1", kind: kindInt, num: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := bulk(s, []string{"1.9", "1.1"}, 0, 5)
	ends := 0
	for _, p := range out {
		if p.Type == gosnmp.EndOfMibView {
			ends++
		}
	}
	if ends != 2 {
		t.Fatalf("endOfMib %d, want 2; %+v", ends, out)
	}
}
