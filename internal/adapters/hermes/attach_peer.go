package hermes

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const tcpOwnerRowSize = 24

// Sentinel errors for the Windows loopback TCP owning-pid lookup. Callers
// fail closed on any of these unless --identity-source token is configured.
var (
	errPeerLookupUnavailable = errors.New("TCP peer pid lookup unavailable")
	errPeerLookupAmbiguous   = errors.New("TCP peer pid lookup ambiguous")
	errPeerLookupNotFound    = errors.New("TCP peer pid lookup found no owning process")
)

// lookupTCPPeerPIDFromConn resolves the client process that owns the accepted
// loopback TCP connection using a raw MIB_TCPTABLE_OWNER_PID buffer as
// returned by iphlpapi!GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL).
func lookupTCPPeerPIDFromConn(conn net.Conn, table []byte) (int, error) {
	if conn == nil {
		return 0, errPeerLookupUnavailable
	}
	local, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || local == nil {
		return 0, errPeerLookupUnavailable
	}
	remote, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || remote == nil {
		return 0, errPeerLookupUnavailable
	}
	clientIP := local.IP.To4()
	serverIP := remote.IP.To4()
	if clientIP == nil || serverIP == nil || local.Port <= 0 || remote.Port <= 0 {
		return 0, errPeerLookupUnavailable
	}
	return findTCPOwnerPID(table, clientIP, local.Port, serverIP, remote.Port)
}

func findTCPOwnerPID(table []byte, clientIP net.IP, clientPort int, serverIP net.IP, serverPort int) (int, error) {
	if len(table) < 4 {
		return 0, fmt.Errorf("%w: short table", errPeerLookupUnavailable)
	}
	count := int(binary.LittleEndian.Uint32(table[:4]))
	if count < 0 || count > (len(table)-4)/tcpOwnerRowSize {
		return 0, fmt.Errorf("%w: malformed table size", errPeerLookupUnavailable)
	}
	need := 4 + count*tcpOwnerRowSize
	if len(table) < need {
		return 0, fmt.Errorf("%w: truncated table", errPeerLookupUnavailable)
	}
	client := clientIP.To4()
	server := serverIP.To4()
	if client == nil || server == nil {
		return 0, fmt.Errorf("%w: non-IPv4 endpoints", errPeerLookupUnavailable)
	}
	var matches []int
	for i := 0; i < count; i++ {
		row := table[4+i*tcpOwnerRowSize : 4+(i+1)*tcpOwnerRowSize]
		// dwLocalAddr / dwRemoteAddr contain the IPv4 bytes in network order.
		localIP := net.IP(append([]byte(nil), row[4:8]...))
		remoteIP := net.IP(append([]byte(nil), row[12:16]...))
		// dwLocalPort / dwRemotePort store the network-order port in the
		// first two bytes of the DWORD on little-endian Windows.
		localPort := int(binary.BigEndian.Uint16(row[8:10]))
		remotePort := int(binary.BigEndian.Uint16(row[16:18]))
		if !localIP.Equal(client) || localPort != clientPort ||
			!remoteIP.Equal(server) || remotePort != serverPort {
			continue
		}
		pid := int(binary.LittleEndian.Uint32(row[20:24]))
		if pid <= 0 {
			continue
		}
		matches = append(matches, pid)
	}
	switch len(matches) {
	case 0:
		return 0, errPeerLookupNotFound
	case 1:
		return matches[0], nil
	default:
		return 0, fmt.Errorf("%w: %d matching rows", errPeerLookupAmbiguous, len(matches))
	}
}

// buildTCPOwnerTable constructs a MIB_TCPTABLE_OWNER_PID byte buffer for
// tests and for the injectable Windows lookup seam.
func buildTCPOwnerTable(rows []tcpOwnerRow) []byte {
	out := make([]byte, 4+len(rows)*tcpOwnerRowSize)
	binary.LittleEndian.PutUint32(out[:4], uint32(len(rows)))
	for i, r := range rows {
		row := out[4+i*tcpOwnerRowSize : 4+(i+1)*tcpOwnerRowSize]
		binary.LittleEndian.PutUint32(row[0:4], r.State)
		copy(row[4:8], r.LocalIP.To4())
		row[8] = byte(r.LocalPort >> 8)
		row[9] = byte(r.LocalPort)
		copy(row[12:16], r.RemoteIP.To4())
		row[16] = byte(r.RemotePort >> 8)
		row[17] = byte(r.RemotePort)
		binary.LittleEndian.PutUint32(row[20:24], uint32(r.OwningPID))
	}
	return out
}

type tcpOwnerRow struct {
	State      uint32
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	OwningPID  int
}
