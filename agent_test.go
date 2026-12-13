// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"fmt"
	"net"
	"strconv"
	"testing"

	"github.com/gosnmp/gosnmp"
)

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

func TestSplitHostPort(t *testing.T) {
	if _, _, err := splitHostPort("127.0.0.1:nope"); err == nil {
		t.Fatal("invalid port returned nil error")
	}
}

func TestBulkHonorsMaxRep(t *testing.T) {
	var vals []rawValue
	for i := 1; i <= 30; i++ {
		vals = append(vals, rawValue{oid: fmt.Sprintf("1.3.6.1.2.%d", i), kind: kindInteger32, num: int64(i)})
	}
	s, err := newStore(vals)
	if err != nil {
		t.Fatal(err)
	}
	if out := bulk(s, []string{"1.3.6.1.2"}, 0, 30); len(out) != 30 {
		t.Fatalf("maxRep 30 returned %d", len(out))
	}

	s, err = newStore([]rawValue{
		{oid: "1.1.1", kind: kindInteger32, num: 1},
		{oid: "1.1.2", kind: kindInteger32, num: 1},
		{oid: "1.1.3", kind: kindInteger32, num: 1},
		{oid: "1.9.1", kind: kindInteger32, num: 1},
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
