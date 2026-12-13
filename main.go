package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
)

func main() {
	mibs := flag.String("mibs", "walks", "directory of walk transcripts")
	export := flag.String("export", "", "write raw PDU fixtures here and exit")
	community := flag.String("community", "public", "SNMPv2c community (PDU mode and -base-port)")
	data := flag.String("data", "", "serve every recording (.snmprec, .walk, .txt) under this directory instead of the built-in PDUs")
	addr := flag.String("listen", "127.0.0.1:1161", "with -data: address for all recordings; the community picks one (snmpsim convention)")
	basePort := flag.Int("base-port", 0, "with -data: give each recording its own port from this one, community -community")
	host := flag.String("host", "127.0.0.1", "with -base-port: listen host")
	mapFile := flag.String("map", "", "with -data: write \"<port> <community>\" lines here")
	flag.Parse()

	if *data != "" {
		if err := serveData(*data, *addr, *host, *basePort, *community, *mapFile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		select {}
	}

	devs := devices(*mibs)
	if *export != "" {
		if err := exportAll(*export, devs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	for _, d := range devs {
		st, err := loadDevice(d)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		conn, err := listen(fmt.Sprintf("0.0.0.0:%d", d.port), *community, st)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s %s %d oids\n", d.name, conn.LocalAddr(), len(st.items))
	}
	select {}
}

// serveData starts the simulator for a directory of recordings, either on one
// address with community selection or on one port per recording.
func serveData(dir, addr, host string, basePort int, community, mapFile string) error {
	c, err := openCorpus(dir)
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
	if basePort <= 0 {
		conn, err := listenResolver(addr, c.byCommunity)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d recordings, community = recording name\n", conn.LocalAddr(), len(c.names))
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

func exportAll(dir string, devs []device) error {
	for _, d := range devs {
		st, err := loadDevice(d)
		if err != nil {
			return err
		}
		dest := filepath.Join(dir, d.dir)
		if err := writeRaw(dest, d.cols, st); err != nil {
			return err
		}
		fmt.Printf("wrote %s (%d oids)\n", dest, len(st.items))
	}
	return nil
}
