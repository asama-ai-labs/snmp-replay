// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
)

const snmprecExt = ".snmprec"

// parseSnmprec reads an snmpsim recording: one "OID|TAG|VALUE" per line.
// TAG is the ASN.1 type (2 Integer32, 4 OCTET STRING, 5 NULL, 6 OBJECT
// IDENTIFIER, 64 IpAddress, 65 Counter32, 66 Gauge32, 67 TimeTicks,
// 68 Opaque, 70 Counter64). A trailing "x" means the value is hex.
// Lines with snmpsim variation modules ("2:numeric") or values that do not
// fit their type are skipped with one summary warning.
func parseSnmprec(text string) ([]rawValue, error) {
	var out []rawValue
	skipped := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		oid, rest, ok := strings.Cut(line, "|")
		if !ok {
			skipped++
			continue
		}
		tag, val, ok := strings.Cut(rest, "|")
		if !ok {
			skipped++
			continue
		}
		v, err := snmprecValue(strings.Trim(oid, "."), tag, val)
		if err != nil {
			skipped++
			continue
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d unsupported snmprec lines\n", skipped)
	}
	return out, nil
}

func snmprecValue(oid, tag, val string) (rawValue, error) {
	if strings.Contains(tag, ":") {
		return rawValue{}, fmt.Errorf("variation module %q", tag)
	}
	hex := strings.HasSuffix(tag, "x")
	base := strings.TrimSuffix(tag, "x")
	if hex && base != "4" && base != "64" && base != "68" {
		return rawValue{}, fmt.Errorf("hex value for tag %q", tag)
	}
	v := rawValue{oid: oid}
	switch base {
	case "2":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < math.MinInt32 || n > math.MaxInt32 {
			return rawValue{}, fmt.Errorf("integer32 %q", val)
		}
		v.kind, v.num = kindInteger32, n
	case "4", "68":
		if hex {
			b, err := decodeHex(val)
			if err != nil && val != "" {
				return rawValue{}, err
			}
			v.kind, v.bytes = kindBytes, b
			if b == nil {
				v.bytes = []byte{}
			}
		} else {
			v.kind, v.text = kindString, val
		}
	case "5":
		v.kind = kindNull
	case "6":
		if _, err := parseOID(val); err != nil {
			return rawValue{}, err
		}
		v.kind, v.text = kindOID, strings.Trim(val, ".")
	case "64":
		ip := val
		if hex {
			b, err := decodeHex(val)
			if err != nil || len(b) != 4 {
				return rawValue{}, fmt.Errorf("ipaddress %q", val)
			}
			ip = net.IP(b).String()
		}
		if p := net.ParseIP(ip); p == nil || p.To4() == nil {
			return rawValue{}, fmt.Errorf("ipaddress %q", val)
		}
		v.kind, v.text = kindIPAddress, ip
	case "65", "66", "67":
		n, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return rawValue{}, fmt.Errorf("unsigned %q", val)
		}
		// Some recordings hold 32-bit counters past their range: wrap like the device would.
		v.unum = n % (1 << 32)
		v.kind = map[string]valueKind{"65": kindCounter32, "66": kindGauge32, "67": kindTimeTicks}[base]
	case "70":
		n, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return rawValue{}, fmt.Errorf("counter64 %q", val)
		}
		v.kind, v.unum = kindCounter64, n
	default:
		return rawValue{}, fmt.Errorf("tag %q", tag)
	}
	return v, nil
}
