package hermes

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

type statusSnapshotConn struct {
	conn net.Conn
}

func (c *statusSnapshotConn) Close() error { return c.conn.Close() }

func (c *statusSnapshotConn) snapshot() (map[string]any, error) {
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.conn.Write([]byte("\n")); err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(c.conn, 1024*1024)).Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid endpoint snapshot JSON: %w", err)
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("empty endpoint snapshot")
	}
	return m, nil
}

func dialUnixStatus(path string) (*statusSnapshotConn, error) {
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return &statusSnapshotConn{conn: conn}, nil
}
