// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

const sampleSnmprec = `1.3.6.1.2.1.1.1.0|4|Sample OS 1.0
1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.99999.1
1.3.6.1.2.1.1.3.0|67|123456
1.3.6.1.2.1.1.5.0|4x|73772d31
1.3.6.1.2.1.2.2.1.8.1|2|1
1.3.6.1.2.1.2.2.1.8.2|2|2
1.3.6.1.2.1.2.2.1.10.1|65|4294967300
1.3.6.1.2.1.4.20.1.1.10.0.0.1|64x|0a000001
1.3.6.1.2.1.4.20.1.1.10.0.0.2|64|10.0.0.2
1.3.6.1.2.1.31.1.1.1.6.1|70|18446744073709551615
1.3.6.1.2.1.99.1|66|42
1.3.6.1.2.1.99.2|2:numeric|min=1,max=2
1.3.6.1.2.1.99.3|2|99999999999
`

func TestParseSnmprecTypes(t *testing.T) {
	vals, err := parseSnmprec(sampleSnmprec)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newStore(vals)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		oid  string
		typ  gosnmp.Asn1BER
		want any
	}{
		{"1.3.6.1.2.1.1.1.0", gosnmp.OctetString, "Sample OS 1.0"},
		{"1.3.6.1.2.1.1.2.0", gosnmp.ObjectIdentifier, "1.3.6.1.4.1.99999.1"},
		{"1.3.6.1.2.1.1.3.0", gosnmp.TimeTicks, uint32(123456)},
		{"1.3.6.1.2.1.2.2.1.8.2", gosnmp.Integer, 2},
		{"1.3.6.1.2.1.2.2.1.10.1", gosnmp.Counter32, uint32(4)}, // wrapped at 2^32
		{"1.3.6.1.2.1.4.20.1.1.10.0.0.1", gosnmp.IPAddress, "10.0.0.1"},
		{"1.3.6.1.2.1.4.20.1.1.10.0.0.2", gosnmp.IPAddress, "10.0.0.2"},
		{"1.3.6.1.2.1.31.1.1.1.6.1", gosnmp.Counter64, uint64(18446744073709551615)},
		{"1.3.6.1.2.1.99.1", gosnmp.Gauge32, uint32(42)},
	}
	for _, c := range cases {
		p, ok := st.get(c.oid)
		if !ok || p.Type != c.typ || p.Value != c.want {
			t.Errorf("%s: ok=%v type=%v value=%#v, want %v %#v", c.oid, ok, p.Type, p.Value, c.typ, c.want)
		}
	}
	host, ok := st.get("1.3.6.1.2.1.1.5.0")
	if !ok || string(host.Value.([]byte)) != "sw-1" {
		t.Errorf("hex string: %+v", host)
	}
	// Variation modules and out-of-range integers are skipped.
	for _, oid := range []string{"1.3.6.1.2.1.99.2", "1.3.6.1.2.1.99.3"} {
		if _, ok := st.get(oid); ok {
			t.Errorf("%s should be skipped", oid)
		}
	}
}

func TestCorpusCommunitySelection(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("vendor_a.snmprec", sampleSnmprec)
	write("sub/vendor_b.snmprec", "1.3.6.1.2.1.1.1.0|4|Device B\n")
	write("walk_c.txt", ".1.3.6.1.2.1.1.1.0 = STRING: \"12345\"\n")
	write("notes.md", "ignored")

	c, err := openCorpus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.names) != 3 {
		t.Fatalf("names: %v", c.names)
	}
	conn, err := listenResolver("127.0.0.1:0", c.byCommunity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h, port, err := splitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := func(community string) *gosnmp.GoSNMP {
		g := &gosnmp.GoSNMP{Target: h, Port: port, Community: community, Version: gosnmp.Version2c, Timeout: 500 * time.Millisecond, Retries: 0}
		if err := g.Connect(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Conn.Close() })
		return g
	}
	for community, want := range map[string]string{"vendor_a": "Sample OS 1.0", "sub/vendor_b": "Device B", "walk_c": "12345"} {
		pkt, err := client(community).Get([]string{"1.3.6.1.2.1.1.1.0"})
		if err != nil {
			t.Fatalf("%s: %v", community, err)
		}
		if got := string(pkt.Variables[0].Value.([]byte)); got != want {
			t.Errorf("%s sysDescr = %q, want %q", community, got, want)
		}
	}

	// A bulk walk returns the typed values in order.
	var got []gosnmp.SnmpPDU
	if err := client("vendor_a").BulkWalk("1.3.6.1.2.1.2.2.1", func(p gosnmp.SnmpPDU) error {
		got = append(got, p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].Type != gosnmp.Counter32 {
		t.Fatalf("bulk walk: %+v", got)
	}

	// Unknown communities get no answer, like a real agent.
	if _, err := client("nope").Get([]string{"1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("unknown community answered")
	}
}

func TestSingleFileServedUnderCommunity(t *testing.T) {
	c, err := openCorpus("testdata/example-host.walk")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := listenResolver("127.0.0.1:0", fixed("public", c.recs[c.names[0]]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h, port, _ := splitHostPort(conn.LocalAddr().String())
	g := &gosnmp.GoSNMP{Target: h, Port: port, Community: "public", Version: gosnmp.Version2c, Timeout: 500 * time.Millisecond}
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Conn.Close() })
	pkt, err := g.Get([]string{"1.3.6.1.2.1.1.5.0"})
	if err != nil || string(pkt.Variables[0].Value.([]byte)) != "host-1" {
		t.Fatalf("sysName: %v %v", pkt, err)
	}
}
