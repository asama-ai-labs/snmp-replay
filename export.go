package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

type device struct {
	name  string
	port  int
	dir   string
	files []string
	cols  []column
}

func devices(mibsDir string) []device {
	return []device{
		{
			name: "panduit-e42",
			port: 1161,
			dir:  "panduit-e42g05l",
			files: []string{
				filepath.Join(mibsDir, "panduit_e42_full.txt"),
			},
			cols: panduitPDUColumns(),
		},
		{
			name: "panduit-p36",
			port: 1162,
			dir:  "panduit-p36e09m",
			files: []string{
				filepath.Join(mibsDir, "panduit_g5_full.txt"),
			},
			cols: panduitG5Columns(),
		},
		{
			name: "raritan-px3",
			port: 1163,
			dir:  "raritan-px3-5730-v2",
			files: []string{
				filepath.Join(mibsDir, "raritan_px3_full.txt"),
			},
			cols: raritanColumns(),
		},
		{
			name: "geist-imd3",
			port: 1164,
			dir:  "geist-imd3",
			files: []string{
				filepath.Join(mibsDir, "geist_imd3.txt"),
			},
			cols: geistColumns(),
		},
	}
}

func loadDevice(d device) (*store, error) {
	vals, err := loadWalkFiles(d.files)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.name, err)
	}
	return newStore(vals)
}

func writeRaw(dir string, cols []column, s *store) error {
	byMod := map[string][]string{}
	for _, mod := range []string{"inventory", "telemetry"} {
		var lines []string
		for _, c := range cols {
			if c.module != mod {
				continue
			}
			lines = append(lines, renderColumn(c, s)...)
		}
		byMod[mod] = lines
	}
	for mod, lines := range byMod {
		path := filepath.Join(dir, mod+".raw.prom")
		body := strings.Join(lines, "\n")
		if body != "" {
			body += "\n"
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func renderColumn(c column, s *store) []string {
	rows := s.under(c.oid, len(c.indexes))
	var lines []string
	for _, row := range rows {
		if line := renderSample(c, row); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func renderSample(c column, row indexed) string {
	labels := map[string]string{}
	for i, name := range c.indexes {
		if i < len(row.indexes) {
			labels[name] = row.indexes[i]
		}
	}
	switch row.pdu.Type {
	case gosnmp.OctetString:
		text, ok := printable(octetString(row.pdu.Value))
		if !ok {
			return ""
		}
		labels[c.name] = text
		return fmt.Sprintf("%s{%s} 1", c.name, formatLabels(labels))
	case gosnmp.ObjectIdentifier:
		labels[c.name] = fmt.Sprint(row.pdu.Value)
		return fmt.Sprintf("%s{%s} 1", c.name, formatLabels(labels))
	default:
		n, ok := pduInt(row.pdu)
		if !ok {
			labels[c.name] = fmt.Sprint(row.pdu.Value)
			return fmt.Sprintf("%s{%s} 1", c.name, formatLabels(labels))
		}
		return fmt.Sprintf("%s{%s} %s", c.name, formatLabels(labels), strconv.FormatInt(n, 10))
	}
}

func octetString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(v)
	}
}

func formatLabels(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, escapeLabel(labels[k])))
	}
	return strings.Join(parts, ",")
}

func printable(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return "", false
		}
	}
	return s, true
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
