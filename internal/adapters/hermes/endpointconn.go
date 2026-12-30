package hermes

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

type endpointConn struct {
	conn    net.Conn
	reader  *bufio.Reader
	writer  *bufio.Writer
	timeout time.Duration
	full    bool
}

func readEndpointLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > limit {
			return nil, errors.New("endpoint reply exceeds line limit")
		}
		buf = append(buf, chunk...)
		if err == nil {
			if n := len(buf); n > 0 && buf[n-1] == '\n' {
				buf = buf[:n-1]
			}
			if n := len(buf); n > 0 && buf[n-1] == '\r' {
				buf = buf[:n-1]
			}
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

func dialEndpoint(socket string, hello *adapter.Hello, timeout time.Duration) (*endpointConn, *adapter.Reply, error) {
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, nil, err
	}
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, socket); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	ec := &endpointConn{
		conn:    conn,
		reader:  bufio.NewReaderSize(conn, 4096),
		writer:  bufio.NewWriter(conn),
		timeout: timeout,
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reply, err := ec.roundTrip(hello)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if !reply.OK {
		_ = conn.Close()
		return nil, reply, nil
	}
	_ = conn.SetDeadline(time.Time{})
	return ec, reply, nil
}

func (e *endpointConn) close() {
	if e != nil && e.conn != nil {
		_ = e.conn.Close()
		e.conn = nil
	}
}

func (e *endpointConn) send(msg adapter.Message) (*adapter.Reply, error) {
	if e == nil || e.conn == nil {
		return nil, errors.New("endpoint connection is closed")
	}
	_ = e.conn.SetWriteDeadline(time.Now().Add(e.timeout))
	reply, err := e.roundTrip(msg)
	if err != nil {
		return nil, err
	}
	return reply, nil
}

func (e *endpointConn) roundTrip(msg adapter.Message) (*adapter.Reply, error) {
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encoding adapter message: %w", err)
	}
	if err := e.conn.SetWriteDeadline(time.Now().Add(e.timeout)); err != nil {
		return nil, err
	}
	if _, err := e.writer.Write(append(data, '\n')); err != nil {
		return nil, err
	}
	if err := e.writer.Flush(); err != nil {
		return nil, err
	}
	if err := e.conn.SetReadDeadline(time.Now().Add(e.timeout)); err != nil {
		return nil, err
	}
	line, err := readEndpointLine(e.reader, adapter.MaxLineBytes)
	if err != nil {
		return nil, err
	}
	var reply adapter.Reply
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, errors.New("invalid endpoint reply")
	}
	return &reply, nil
}
