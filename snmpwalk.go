// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// walkLineRE matches the start of one snmpwalk result: a numeric OID, then
// " = ". net-snmp prints "iso." for the 1. root when it has no MIBs loaded,
// and a leading dot with -On, so all three spellings are accepted.
var walkLineRE = regexp.MustCompile(`^\s*\.?((?:iso|\d+)(?:\.\d+)+)\s*=\s?(.*)$`)

// parseSnmpwalk reads the text net-snmp's snmpwalk and snmpbulkwalk print
// with numeric OIDs (snmpwalk -On, or the default output on a host without
// MIBs):
//
//	.1.3.6.1.2.1.1.1.0 = STRING: "Linux host 6.1"
//	.1.3.6.1.2.1.1.3.0 = Timeticks: (8123456) 22:34:54.56
//	.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 12345
//	.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 11 22 33 44 55
//
// A value that wraps onto the next line (a multi-line STRING, a long
// Hex-STRING) is joined to the line before it. A line with no "TYPE:" prefix
// is read as an integer when it looks like one and as a string otherwise.
// Lines whose OID is a symbolic name (SNMPv2-MIB::sysDescr.0), error lines
// ("No Such Object available on this agent at this OID"), and types with no
// plain value (Opaque, Network Address) are skipped, with one summary
// warning, because a replay needs numeric OIDs.
func parseSnmpwalk(text string) []rawValue {
	type entry struct{ oid, val string }
	var entries []entry
	skipped := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if m := walkLineRE.FindStringSubmatch(line); m != nil {
			oid := m[1]
			if strings.HasPrefix(oid, "iso.") {
				oid = "1." + strings.TrimPrefix(oid, "iso.")
			}
			entries = append(entries, entry{oid, m[2]})
			continue
		}
		if strings.HasPrefix(line, "No Such ") || strings.HasPrefix(line, "No more variables") || strings.HasPrefix(line, "End of MIB") {
			skipped++
			continue
		}
		// A line that is not a new result continues the value before it,
		// unless it is a symbolic or error result we cannot replay.
		if strings.Contains(line, " = ") && !strings.HasPrefix(line, " ") {
			skipped++
			// Cut off any continuation of this skipped result too.
			entries = append(entries, entry{"", ""})
			continue
		}
		if n := len(entries); n > 0 && entries[n-1].oid != "" {
			entries[n-1].val += "\n" + line
		}
	}
	var out []rawValue
	for _, e := range entries {
		if e.oid == "" {
			continue
		}
		v, ok := walkValue(e.oid, e.val)
		if !ok {
			skipped++
			continue
		}
		out = append(out, v)
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d snmpwalk lines that are not numeric-OID values\n", skipped)
	}
	return out
}

// walkValue converts the text after " = " into a value.
func walkValue(oid, val string) (rawValue, bool) {
	tag, body, typed := strings.Cut(val, ": ")
	if !typed {
		// "STRING:" with an empty value has no trailing space.
		if t, ok := strings.CutSuffix(val, ":"); ok && isWalkTag(t) {
			tag, body, typed = t, "", true
		}
	}
	if !typed || !isWalkTag(tag) {
		return untypedWalkValue(oid, val), true
	}
	v := rawValue{oid: oid}
	switch strings.ToLower(tag) {
	case "string":
		v.kind, v.text = kindString, unquote(body)
	case "hex-string":
		b, err := hexBytes(body)
		if err != nil {
			return rawValue{}, false
		}
		v.kind, v.bytes = kindBytes, b
	case "bits":
		b, err := hexBytes(leadingHex(body))
		if err != nil {
			return rawValue{}, false
		}
		v.kind, v.bytes = kindBytes, b
	case "integer", "integer32":
		n, ok := walkInteger(body)
		if !ok || n < math.MinInt32 || n > math.MaxInt32 {
			return rawValue{}, false
		}
		v.kind, v.num = kindInteger32, n
	case "gauge32", "unsigned32", "counter32", "timeticks":
		n, ok := walkUnsigned(body, strings.EqualFold(tag, "timeticks"))
		if !ok {
			return rawValue{}, false
		}
		v.unum = n % (1 << 32)
		v.kind = map[string]valueKind{"gauge32": kindGauge32, "unsigned32": kindGauge32, "counter32": kindCounter32, "timeticks": kindTimeTicks}[strings.ToLower(tag)]
	case "counter64":
		n, err := strconv.ParseUint(strings.TrimSpace(body), 10, 64)
		if err != nil {
			return rawValue{}, false
		}
		v.kind, v.unum = kindCounter64, n
	case "ipaddress":
		ip := net.ParseIP(strings.TrimSpace(body))
		if ip == nil || ip.To4() == nil {
			return rawValue{}, false
		}
		v.kind, v.text = kindIPAddress, ip.To4().String()
	case "oid":
		o := strings.TrimSpace(body)
		o = strings.TrimPrefix(o, ".")
		if strings.HasPrefix(o, "iso.") {
			o = "1." + strings.TrimPrefix(o, "iso.")
		}
		if _, err := parseOID(o); err != nil {
			return rawValue{}, false
		}
		v.kind, v.text = kindOID, o
	default:
		return rawValue{}, false
	}
	return v, true
}

var walkTags = map[string]bool{
	"string": true, "hex-string": true, "bits": true, "integer": true, "integer32": true,
	"gauge32": true, "unsigned32": true, "counter32": true, "counter64": true,
	"timeticks": true, "ipaddress": true, "oid": true,
	"opaque": true, "network address": true, "objid": true,
}

func isWalkTag(t string) bool { return walkTags[strings.ToLower(t)] }

// untypedWalkValue reads a value with no type tag, as hand-written or
// trimmed walks have: a decimal integer, a quoted or bare string, or 0x hex.
func untypedWalkValue(oid, val string) rawValue {
	val = strings.TrimSpace(val)
	if n, err := strconv.ParseInt(val, 10, 64); err == nil {
		if n >= math.MinInt32 && n <= math.MaxInt32 {
			return rawValue{oid: oid, kind: kindInteger32, num: n}
		}
		return rawValue{oid: oid, kind: kindString, text: val}
	}
	if rest, ok := strings.CutPrefix(strings.ToLower(val), "0x"); ok {
		if b, err := decodeHex(rest); err == nil {
			return rawValue{oid: oid, kind: kindBytes, bytes: b}
		}
	}
	return rawValue{oid: oid, kind: kindString, text: unquote(val)}
}

// unquote strips the double quotes net-snmp puts around a STRING.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// walkInteger reads "5", "up(1)" or "5 milli-seconds".
func walkInteger(body string) (int64, bool) {
	body = strings.TrimSpace(body)
	if i := strings.LastIndex(body, "("); i >= 0 && strings.HasSuffix(strings.Fields(body[i:])[0], ")") {
		if n, err := strconv.ParseInt(strings.Trim(strings.Fields(body[i:])[0], "()"), 10, 64); err == nil {
			return n, true
		}
	}
	f := strings.Fields(body)
	if len(f) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	return n, err == nil
}

// walkUnsigned reads "5", "5 units" or, for Timeticks, "(8123456) 22:34:54.56".
func walkUnsigned(body string, ticks bool) (uint64, bool) {
	body = strings.TrimSpace(body)
	if ticks {
		if rest, ok := strings.CutPrefix(body, "("); ok {
			num, _, _ := strings.Cut(rest, ")")
			n, err := strconv.ParseUint(strings.TrimSpace(num), 10, 64)
			return n, err == nil
		}
	}
	f := strings.Fields(body)
	if len(f) == 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(f[0], 10, 64)
	return n, err == nil
}

// hexBytes reads net-snmp's "00 1A 2B" (also "00:1A:2B") byte display.
func hexBytes(s string) ([]byte, error) {
	s = strings.NewReplacer("\n", " ", ":", " ", "\t", " ").Replace(strings.TrimSpace(s))
	if s == "" {
		return []byte{}, nil
	}
	var out []byte
	for _, f := range strings.Fields(s) {
		if len(f) > 2 {
			return nil, fmt.Errorf("hex byte %q", f)
		}
		n, err := strconv.ParseUint(f, 16, 8)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(n))
	}
	return out, nil
}

// leadingHex keeps the hex bytes a BITS value starts with and drops the
// bit names after them ("80 sunday(0)").
func leadingHex(s string) string {
	var keep []string
	for _, f := range strings.Fields(s) {
		if len(f) != 2 {
			break
		}
		if _, err := strconv.ParseUint(f, 16, 8); err != nil {
			break
		}
		keep = append(keep, f)
	}
	return strings.Join(keep, " ")
}
