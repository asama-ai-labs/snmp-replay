package main

import (
	"fmt"
	"net"

	"github.com/gosnmp/gosnmp"
)

const (
	pduGet      = 0xa0
	pduGetNext  = 0xa1
	pduResponse = 0xa2
	pduSet      = 0xa3
	pduGetBulk  = 0xa5
)

// resolver picks the store for a request's community; false drops the request.
type resolver func(community string) (*store, bool)

func listen(addr, community string, s *store) (*net.UDPConn, error) {
	return listenResolver(addr, func(c string) (*store, bool) { return s, c == community })
}

func listenResolver(addr string, r resolver) (*net.UDPConn, error) {
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udp)
	if err != nil {
		return nil, err
	}
	go serve(conn, r)
	return conn, nil
}

func serve(conn *net.UDPConn, r resolver) {
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp, ok := handle(buf[:n], r)
		if !ok {
			continue
		}
		_, _ = conn.WriteToUDP(resp, peer)
	}
}

func handle(packet []byte, r resolver) ([]byte, bool) {
	comm, pduType, reqID, f1, f2, oids, err := decodeRequest(packet)
	if err != nil {
		return nil, false
	}
	s, ok := r(comm)
	if !ok {
		return nil, false
	}
	resp := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: comm,
		PDUType:   gosnmp.GetResponse,
		RequestID: reqID,
	}
	switch pduType {
	case pduGet:
		for _, oid := range oids {
			pdu, ok := s.get(oid)
			if !ok {
				pdu = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}
			}
			resp.Variables = append(resp.Variables, pdu)
		}
	case pduGetNext:
		for _, oid := range oids {
			pdu, ok := s.next(oid)
			if !ok {
				pdu = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView}
			}
			resp.Variables = append(resp.Variables, pdu)
		}
	case pduGetBulk:
		resp.Variables = bulk(s, oids, int(f1), int(f2))
	case pduSet:
		resp.Error = gosnmp.ReadOnly
		if len(oids) > 0 {
			resp.ErrorIndex = 1
		}
		for _, oid := range oids {
			resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null})
		}
	default:
		return nil, false
	}
	out, err := resp.MarshalMsg()
	if err != nil {
		return nil, false
	}
	return out, true
}

func bulk(s *store, oids []string, nonRepeaters, maxRep int) []gosnmp.SnmpPDU {
	if nonRepeaters < 0 {
		nonRepeaters = 0
	}
	if maxRep < 0 {
		maxRep = 0
	}
	if maxRep > 50 {
		maxRep = 50
	}
	if nonRepeaters > len(oids) {
		nonRepeaters = len(oids)
	}
	var out []gosnmp.SnmpPDU
	for i := 0; i < nonRepeaters; i++ {
		pdu, ok := s.next(oids[i])
		if !ok {
			pdu = gosnmp.SnmpPDU{Name: oids[i], Type: gosnmp.EndOfMibView}
		}
		out = append(out, pdu)
	}
	rest := oids[nonRepeaters:]
	if len(rest) == 0 || maxRep == 0 {
		return out
	}
	cursors := append([]string{}, rest...)
	done := make([]bool, len(cursors))
	for rep := 0; rep < maxRep; rep++ {
		active := false
		for i, oid := range cursors {
			if done[i] {
				continue
			}
			pdu, ok := s.next(oid)
			if !ok {
				out = append(out, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView})
				done[i] = true
				continue
			}
			out = append(out, pdu)
			cursors[i] = pdu.Name
			active = true
		}
		if !active {
			break
		}
	}
	return out
}

func pduInt(p gosnmp.SnmpPDU) (int64, bool) {
	switch v := p.Value.(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		return int64(v), true
	default:
		return 0, false
	}
}

func mustGetInt(s *store, oid string) (int64, error) {
	p, ok := s.get(oid)
	if !ok {
		return 0, fmt.Errorf("missing %s", oid)
	}
	n, ok := pduInt(p)
	if !ok {
		return 0, fmt.Errorf("%s is %T", oid, p.Value)
	}
	return n, nil
}
