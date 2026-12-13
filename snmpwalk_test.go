// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"reflect"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func loadStore(t *testing.T, path string) *store {
	t.Helper()
	vals, err := loadRecording(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newStore(vals)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestParseSnmpwalkTypes(t *testing.T) {
	st := loadStore(t, "testdata/example-host.walk")
	cases := []struct {
		oid  string
		typ  gosnmp.Asn1BER
		want any
	}{
		{"1.3.6.1.2.1.1.1.0", gosnmp.OctetString, "Example OS 1.0 (build 42)"},
		{"1.3.6.1.2.1.1.2.0", gosnmp.ObjectIdentifier, "1.3.6.1.4.1.99999.1"},
		{"1.3.6.1.2.1.1.3.0", gosnmp.TimeTicks, uint32(8123456)},
		{"1.3.6.1.2.1.1.6.0", gosnmp.OctetString, "line one\nline two"}, // wrapped value
		{"1.3.6.1.2.1.2.1.0", gosnmp.Integer, 2},
		{"1.3.6.1.2.1.2.2.1.6.2", gosnmp.OctetString, []byte{2, 0, 0, 0, 0, 2}},
		{"1.3.6.1.2.1.2.2.1.8.1", gosnmp.Integer, 1}, // up(1)
		{"1.3.6.1.2.1.2.2.1.10.1", gosnmp.Counter32, uint32(4294967290)},
		{"1.3.6.1.2.1.2.2.1.5.1", gosnmp.Gauge32, uint32(1000000000)},
		{"1.3.6.1.2.1.4.20.1.1.10.0.0.1", gosnmp.IPAddress, "10.0.0.1"},
		{"1.3.6.1.2.1.31.1.1.1.6.1", gosnmp.Counter64, uint64(18446744073709551615)},
		{"1.3.6.1.2.1.31.1.1.1.18.1", gosnmp.OctetString, ""},
	}
	for _, c := range cases {
		p, ok := st.get(c.oid)
		if !ok || p.Type != c.typ {
			t.Errorf("%s: ok=%v type=%v, want %v", c.oid, ok, p.Type, c.typ)
			continue
		}
		got := p.Value
		if c.typ == gosnmp.OctetString {
			// The agent hands strings over as []byte or string; compare bytes.
			switch v := got.(type) {
			case string:
				got = []byte(v)
			}
			switch w := c.want.(type) {
			case string:
				c.want = []byte(w)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.oid, got, c.want)
		}
	}
}

// The same device recorded as snmpwalk text and as snmprec must replay alike.
func TestWalkAndSnmprecAgree(t *testing.T) {
	walk := loadStore(t, "testdata/example-host.walk")
	rec := loadStore(t, "testdata/example-host.snmprec")
	if len(rec.items) == 0 {
		t.Fatal("empty snmprec")
	}
	for _, b := range rec.items {
		w, ok := walk.get(b.pdu.Name)
		if !ok || w.Type != b.pdu.Type {
			t.Errorf("%s: walk %v/%v, snmprec %v", b.pdu.Name, ok, w.Type, b.pdu.Type)
			continue
		}
		if !reflect.DeepEqual(asBytes(w.Value), asBytes(b.pdu.Value)) {
			t.Errorf("%s: walk %#v, snmprec %#v", b.pdu.Name, w.Value, b.pdu.Value)
		}
	}
}

func asBytes(v any) any {
	if s, ok := v.(string); ok {
		return []byte(s)
	}
	return v
}

func TestParseSnmpwalkWithoutMIBs(t *testing.T) {
	st := loadStore(t, "testdata/example-nomibs.walk")
	if len(st.items) != 4 {
		t.Fatalf("%d items, want 4 (symbolic and error lines skipped)", len(st.items))
	}
	p, ok := st.get("1.3.6.1.2.1.1.2.0")
	if !ok || p.Type != gosnmp.ObjectIdentifier || p.Value != "1.3.6.1.4.1.99999.1" {
		t.Fatalf("iso. OID value: %+v", p)
	}
	if p, ok := st.get("1.3.6.1.2.1.1.1.0"); !ok || string(asBytes(p.Value).([]byte)) != "Example OS 1.0" {
		t.Fatalf("unquoted string: %+v", p)
	}
}

func TestSnmpwalkUntypedValues(t *testing.T) {
	vals := parseSnmpwalk(".1.3.6.1.2.1.1.7.0 = 72\n.1.3.6.1.2.1.1.9.0 = \"text\"\n.1.3.6.1.2.1.1.10.0 = 0x0A0B\n")
	want := []rawValue{
		{oid: "1.3.6.1.2.1.1.7.0", kind: kindInteger32, num: 72},
		{oid: "1.3.6.1.2.1.1.9.0", kind: kindString, text: "text"},
		{oid: "1.3.6.1.2.1.1.10.0", kind: kindBytes, bytes: []byte{0x0a, 0x0b}},
	}
	if !reflect.DeepEqual(vals, want) {
		t.Fatalf("got %+v", vals)
	}
}

func TestSnmpwalkBitsAndWrappedHex(t *testing.T) {
	vals := parseSnmpwalk(".1.3.6.1.2.1.9.1 = BITS: 80 40 sunday(0) monday(1)\n.1.3.6.1.2.1.9.2 = Hex-STRING: 00 11 22 33\n 44 55\n")
	if len(vals) != 2 || !reflect.DeepEqual(vals[0].bytes, []byte{0x80, 0x40}) || !reflect.DeepEqual(vals[1].bytes, []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}) {
		t.Fatalf("got %+v", vals)
	}
}
