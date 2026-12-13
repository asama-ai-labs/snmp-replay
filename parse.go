// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

// rawValue is one recorded OID with the value as the recording wrote it; the
// store converts it to an SNMP value.
type rawValue struct {
	oid   string
	kind  valueKind
	text  string
	num   int64
	unum  uint64 // kindCounter32, kindGauge32, kindTimeTicks, kindCounter64
	bytes []byte
}

type valueKind int

const (
	kindString valueKind = iota
	kindBytes
	kindOID
	kindInteger32
	kindCounter32
	kindGauge32
	kindTimeTicks
	kindCounter64
	kindIPAddress // text is dotted quad
	kindNull
)

// loadRecording reads one recording: an snmpsim .snmprec file, or snmpwalk
// text (any other extension). The first value of a repeated OID wins.
func loadRecording(path string) ([]rawValue, error) {
	text, err := readWalkText(path)
	if err != nil {
		return nil, err
	}
	var vals []rawValue
	if strings.HasSuffix(path, snmprecExt) {
		if vals, err = parseSnmprec(text); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else {
		vals = parseSnmpwalk(text)
	}
	var out []rawValue
	seen := map[string]struct{}{}
	for _, v := range vals {
		if _, ok := seen[v.oid]; ok {
			continue
		}
		seen[v.oid] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

func readWalkText(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		return decodeUTF16(b[2:]), nil
	}
	if len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff {
		return decodeUTF16(swapUTF16(b[2:])), nil
	}
	if looksUTF16LE(b) {
		return decodeUTF16(b), nil
	}
	return string(b), nil
}

func looksUTF16LE(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	zeros := 0
	for i := 1; i < 16 && i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	return zeros >= 4
}

func swapUTF16(b []byte) []byte {
	out := make([]byte, len(b))
	for i := 0; i+1 < len(b); i += 2 {
		out[i], out[i+1] = b[i+1], b[i]
	}
	return out
}

func decodeUTF16(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[i*2]) | uint16(b[i*2+1])<<8
	}
	return string(utf16.Decode(u))
}

func decodeHex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s)%2 != 0 || s == "" {
		return nil, fmt.Errorf("odd hex")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}
