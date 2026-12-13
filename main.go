// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Asama Inc.

// Command snmp-replay is a read-only SNMPv2c agent that answers from recorded
// data: snmpwalk output or snmpsim (.snmprec) recordings. It does not care
// what device the recording came from.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: snmp-replay -data PATH [flags]

PATH is a recording file or a directory of recordings (.snmprec, .walk, .txt).
A directory is served on one port, where the community selects the recording
by its path under PATH without the extension (as snmpsim does), or on one
port per recording with -base-port.

`)
		flag.PrintDefaults()
	}
	data := flag.String("data", "", "recording file, or directory of recordings (.snmprec, .walk, .txt) (required)")
	addr := flag.String("listen", "127.0.0.1:1161", "address to listen on; a directory is served on it with the community selecting the recording")
	community := flag.String("community", "public", "community for a single file and for -base-port")
	basePort := flag.Int("base-port", 0, "give each recording its own port from this one, community -community")
	host := flag.String("host", "127.0.0.1", "with -base-port: listen host")
	mapFile := flag.String("map", "", `write "<port> <recording>" lines here`)
	flag.Parse()

	if *data == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := start(*data, *addr, *host, *basePort, *community, *mapFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	select {}
}

// start starts the agent for a recording file or a directory of recordings,
// either on one address or on one port per recording.
func start(path, addr, host string, basePort int, community, mapFile string) error {
	c, err := openCorpus(path)
	if err != nil {
		return err
	}
	var m io.Writer = io.Discard
	if mapFile != "" {
		f, err := os.Create(mapFile)
		if err != nil {
			return err
		}
		defer f.Close()
		m = f
	}
	single := len(c.names) == 1 && c.recs[c.names[0]].path == path
	if basePort <= 0 {
		r := resolver(c.byCommunity)
		what := "community = recording name"
		if single {
			r, what = fixed(community, c.recs[c.names[0]]), "community "+community
		}
		conn, err := listenResolver(addr, r)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d recording(s), %s\n", conn.LocalAddr(), len(c.names), what)
		for _, n := range c.names {
			fmt.Fprintf(m, "%d %s\n", conn.LocalAddr().(*net.UDPAddr).Port, n)
		}
		return nil
	}
	for i, n := range c.names {
		port := basePort + i
		conn, err := listenResolver(fmt.Sprintf("%s:%d", host, port), fixed(community, c.recs[n]))
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		fmt.Printf("%s %s\n", conn.LocalAddr(), n)
		fmt.Fprintf(m, "%d %s\n", port, n)
	}
	return nil
}
