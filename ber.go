// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

package main

import (
	"fmt"
)

func readTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("truncated tlv")
	}
	tag = b[0]
	n, rest, err := readLen(b[1:])
	if err != nil {
		return 0, nil, nil, err
	}
	if n < 0 || len(rest) < n {
		return 0, nil, nil, fmt.Errorf("truncated value")
	}
	return tag, rest[:n], rest[n:], nil
}

func readLen(b []byte) (int, []byte, error) {
	if len(b) == 0 {
		return 0, nil, fmt.Errorf("truncated length")
	}
	if b[0] < 0x80 {
		return int(b[0]), b[1:], nil
	}
	n := int(b[0] & 0x7f)
	if n == 0 || n > 4 || len(b) < 1+n {
		return 0, nil, fmt.Errorf("bad length")
	}
	v := 0
	for i := 0; i < n; i++ {
		v = v<<8 | int(b[1+i])
	}
	return v, b[1+n:], nil
}

func decodeInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	neg := b[0]&0x80 != 0
	var v int64
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	if neg {
		shift := 64 - len(b)*8
		if shift > 0 {
			v = v << shift >> shift
		}
	}
	return v
}

func decodeOID(b []byte) (string, error) {
	if len(b) == 0 {
		return "", fmt.Errorf("empty oid")
	}
	var parts []int
	first := true
	for len(b) > 0 {
		val := 0
		n := 0
		terminated := false
		for len(b) > 0 {
			if n == 5 {
				return "", fmt.Errorf("oid subidentifier too long")
			}
			c := b[0]
			b = b[1:]
			n++
			val = val<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				terminated = true
				break
			}
		}
		if !terminated {
			return "", fmt.Errorf("unterminated oid")
		}
		if first {
			first = false
			switch {
			case val < 40:
				parts = append(parts, 0, val)
			case val < 80:
				parts = append(parts, 1, val-40)
			default:
				parts = append(parts, 2, val-80)
			}
			continue
		}
		parts = append(parts, val)
	}
	return formatOID(parts), nil
}

func decodeRequest(packet []byte) (community string, pduType byte, reqID uint32, field1, field2 int64, oids []string, err error) {
	tag, body, _, err := readTLV(packet)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	if tag != 0x30 {
		return "", 0, 0, 0, 0, nil, fmt.Errorf("not a sequence")
	}
	_, ver, body, err := readTLV(body)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	_ = ver
	_, comm, body, err := readTLV(body)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	community = string(comm)
	if len(body) == 0 {
		return "", 0, 0, 0, 0, nil, fmt.Errorf("missing pdu")
	}
	pduType = body[0]
	_, pdu, _, err := readTLV(body)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	_, idb, pdu, err := readTLV(pdu)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	reqID = uint32(decodeInt(idb))
	_, f1, pdu, err := readTLV(pdu)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	field1 = decodeInt(f1)
	_, f2, pdu, err := readTLV(pdu)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	field2 = decodeInt(f2)
	_, vbl, _, err := readTLV(pdu)
	if err != nil {
		return "", 0, 0, 0, 0, nil, err
	}
	for len(vbl) > 0 {
		_, vb, rest, err := readTLV(vbl)
		if err != nil {
			return "", 0, 0, 0, 0, nil, err
		}
		vbl = rest
		_, ob, _, err := readTLV(vb)
		if err != nil {
			return "", 0, 0, 0, 0, nil, err
		}
		oid, err := decodeOID(ob)
		if err != nil {
			return "", 0, 0, 0, 0, nil, err
		}
		oids = append(oids, oid)
	}
	return community, pduType, reqID, field1, field2, oids, nil
}
