package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

var errBelowInt32 = errors.New("integer below int32 range")

type binding struct {
	parts []int
	pdu   gosnmp.SnmpPDU
}

type store struct {
	items []binding
}

func newStore(vals []rawValue) (*store, error) {
	s := &store{}
	for _, v := range vals {
		b, err := toBinding(v)
		if errors.Is(err, errBelowInt32) {
			fmt.Fprintf(os.Stderr, "warning: skip %s: integer %d below int32 range\n", v.oid, v.num)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.oid, err)
		}
		s.items = append(s.items, b)
	}
	sort.Slice(s.items, func(i, j int) bool {
		return cmpOID(s.items[i].parts, s.items[j].parts) < 0
	})
	return s, nil
}

func toBinding(v rawValue) (binding, error) {
	parts, err := parseOID(v.oid)
	if err != nil {
		return binding{}, err
	}
	name := formatOID(parts)
	pdu := gosnmp.SnmpPDU{Name: name}
	switch v.kind {
	case kindInt:
		switch {
		case v.num < math.MinInt32:
			return binding{}, errBelowInt32
		case v.num > math.MaxUint32:
			return binding{}, fmt.Errorf("integer %d out of range", v.num)
		case v.num > math.MaxInt32:
			pdu.Type = gosnmp.Gauge32
			pdu.Value = uint32(v.num)
		default:
			pdu.Type = gosnmp.Integer
			pdu.Value = int(v.num)
		}
	case kindBytes:
		pdu.Type = gosnmp.OctetString
		pdu.Value = v.bytes
	case kindOID:
		pdu.Type = gosnmp.ObjectIdentifier
		pdu.Value = v.text
	case kindInteger32:
		pdu.Type = gosnmp.Integer
		pdu.Value = int(v.num)
	case kindCounter32:
		pdu.Type = gosnmp.Counter32
		pdu.Value = uint32(v.unum)
	case kindGauge32:
		pdu.Type = gosnmp.Gauge32
		pdu.Value = uint32(v.unum)
	case kindTimeTicks:
		pdu.Type = gosnmp.TimeTicks
		pdu.Value = uint32(v.unum)
	case kindCounter64:
		pdu.Type = gosnmp.Counter64
		pdu.Value = v.unum
	case kindIPAddress:
		pdu.Type = gosnmp.IPAddress
		pdu.Value = v.text
	case kindNull:
		pdu.Type = gosnmp.Null
	default:
		pdu.Type = gosnmp.OctetString
		pdu.Value = v.text
	}
	return binding{parts: parts, pdu: pdu}, nil
}

func (s *store) get(oid string) (gosnmp.SnmpPDU, bool) {
	parts, err := parseOID(oid)
	if err != nil {
		return gosnmp.SnmpPDU{}, false
	}
	i := sort.Search(len(s.items), func(i int) bool {
		return cmpOID(s.items[i].parts, parts) >= 0
	})
	if i < len(s.items) && cmpOID(s.items[i].parts, parts) == 0 {
		return s.items[i].pdu, true
	}
	return gosnmp.SnmpPDU{Name: formatOID(parts), Type: gosnmp.NoSuchObject}, false
}

func (s *store) next(oid string) (gosnmp.SnmpPDU, bool) {
	parts, err := parseOID(oid)
	if err != nil {
		return gosnmp.SnmpPDU{}, false
	}
	i := sort.Search(len(s.items), func(i int) bool {
		return cmpOID(s.items[i].parts, parts) > 0
	})
	if i >= len(s.items) {
		return gosnmp.SnmpPDU{Name: formatOID(parts), Type: gosnmp.EndOfMibView}, false
	}
	return s.items[i].pdu, true
}

func (s *store) under(prefix string, nIndex int) []indexed {
	base, err := parseOID(prefix)
	if err != nil {
		return nil
	}
	var out []indexed
	i := sort.Search(len(s.items), func(i int) bool {
		return cmpOID(s.items[i].parts, base) >= 0
	})
	for ; i < len(s.items); i++ {
		item := s.items[i]
		if !hasPrefix(item.parts, base) {
			break
		}
		rest := item.parts[len(base):]
		if nIndex == 0 {
			if len(rest) == 1 && rest[0] == 0 || len(rest) == 0 {
				out = append(out, indexed{pdu: item.pdu})
			}
			continue
		}
		if len(rest) != nIndex {
			continue
		}
		idx := make([]string, nIndex)
		for j, p := range rest {
			idx[j] = fmt.Sprintf("%d", p)
		}
		out = append(out, indexed{pdu: item.pdu, indexes: idx})
	}
	return out
}

type indexed struct {
	pdu     gosnmp.SnmpPDU
	indexes []string
}

func parseOID(oid string) ([]int, error) {
	oid = strings.Trim(oid, ".")
	if oid == "" {
		return nil, fmt.Errorf("empty oid")
	}
	fields := strings.Split(oid, ".")
	out := make([]int, len(fields))
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad oid component %q", f)
		}
		out[i] = n
	}
	return out, nil
}

func formatOID(parts []int) string {
	b := strings.Builder{}
	for i, p := range parts {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.Itoa(p))
	}
	return b.String()
}

func cmpOID(a, b []int) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func hasPrefix(oid, prefix []int) bool {
	if len(oid) < len(prefix) {
		return false
	}
	for i := range prefix {
		if oid[i] != prefix[i] {
			return false
		}
	}
	return true
}
