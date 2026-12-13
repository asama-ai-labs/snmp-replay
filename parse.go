package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

// varbind is one captured OID. typ is a gosnmp Asn1BER value stored as a byte
// so this file does not import gosnmp; the agent converts it.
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
	// kindInt is an untyped number from a walk transcript: Integer, or
	// Gauge32 above the int32 range.
	kindInt valueKind = iota
	kindString
	kindBytes
	kindOID
	// Typed values come from .snmprec recordings, which carry the ASN.1 type.
	kindInteger32
	kindCounter32
	kindGauge32
	kindTimeTicks
	kindCounter64
	kindIPAddress // text is dotted quad
	kindNull
)

func loadWalkFiles(paths []string) ([]rawValue, error) {
	var out []rawValue
	seen := map[string]struct{}{}
	for _, path := range paths {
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
			vals = parseWalk(text)
		}
		for _, v := range vals {
			if _, ok := seen[v.oid]; ok {
				continue
			}
			seen[v.oid] = struct{}{}
			out = append(out, v)
		}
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

func parseWalk(text string) []rawValue {
	var out []rawValue
	base := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if i := strings.Index(line, "walking "); i >= 0 {
			rest := line[i+len("walking "):]
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				base = strings.Trim(fields[0], ".")
			}
			continue
		}
		if base == "" {
			continue
		}
		rel, val, ok := splitWalkLine(line)
		if !ok {
			continue
		}
		oid := base + "." + strings.Trim(rel, ".")
		out = append(out, classify(oid, val))
	}
	return out
}

func splitWalkLine(line string) (rel, val string, ok bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, ".") {
		return "", "", false
	}
	eq := strings.Index(line, "=")
	if eq < 0 {
		return "", "", false
	}
	rel = strings.TrimSpace(line[:eq])
	val = strings.TrimSpace(line[eq+1:])
	return strings.TrimPrefix(rel, "."), val, true
}

func classify(oid, val string) rawValue {
	if val == "" {
		return rawValue{oid: oid, kind: kindString, text: ""}
	}
	// STR: forces a string, for values that would otherwise parse as a number or OID.
	if rest, ok := strings.CutPrefix(val, "STR:"); ok {
		return rawValue{oid: oid, kind: kindString, text: rest}
	}
	if strings.HasPrefix(val, "0x") || strings.HasPrefix(val, "0X") {
		if b, err := decodeHex(val[2:]); err == nil {
			return rawValue{oid: oid, kind: kindBytes, bytes: b}
		}
	}
	if text, ok := dottedOID(val); ok {
		return rawValue{oid: oid, kind: kindOID, text: text}
	}
	if n, err := strconv.ParseInt(val, 10, 64); err == nil && !strings.ContainsAny(val, ".eE") {
		return rawValue{oid: oid, kind: kindInt, num: n, text: val}
	}
	if resolved, ok := resolveOID(val); ok {
		return rawValue{oid: oid, kind: kindOID, text: resolved}
	}
	return rawValue{oid: oid, kind: kindString, text: val}
}

// dottedOID reports a raw SNMP OID such as 1.3.6.1.4.1…. Version strings
// like 1.0.12 stay ordinary text.
func dottedOID(val string) (string, bool) {
	val = strings.TrimPrefix(val, ".")
	if val != "1.3.6.1" && !strings.HasPrefix(val, "1.3.6.1.") {
		return "", false
	}
	for _, p := range strings.Split(val, ".") {
		if p == "" {
			return "", false
		}
		if _, err := strconv.Atoi(p); err != nil {
			return "", false
		}
	}
	return val, true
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

func resolveOID(val string) (string, bool) {
	sym, rest, ok := strings.Cut(val, "::")
	if !ok || sym == "" || rest == "" {
		return "", false
	}
	if bytes.ContainsRune([]byte(rest), ' ') {
		return "", false
	}
	var prefix string
	switch sym {
	case "SNMPv2-SMI":
		switch {
		case strings.HasPrefix(rest, "enterprises."):
			prefix = "1.3.6.1.4.1." + strings.TrimPrefix(rest, "enterprises.")
		case strings.HasPrefix(rest, "mib-2."):
			prefix = "1.3.6.1.2.1." + strings.TrimPrefix(rest, "mib-2.")
		case strings.HasPrefix(rest, "snmpModules."):
			prefix = "1.3.6.1.6.3." + strings.TrimPrefix(rest, "snmpModules.")
		default:
			return "", false
		}
		return strings.Trim(prefix, "."), true
	default:
		return "", false
	}
}
