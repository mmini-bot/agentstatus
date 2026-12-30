package adapter

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// DefaultClientDialTimeout bounds connecting to and talking with an adapter
// socket.
const DefaultClientDialTimeout = 2 * time.Second

// ClientConfig configures a reusable adapter socket client.
type ClientConfig struct {
	SocketPath  string
	Hello       Hello
	Logger      *slog.Logger
	DialTimeout time.Duration
}

// Client talks the adapter protocol to one endpoint socket. It sends hello on
// every new connection and reconnects automatically when the endpoint restarts.
type Client struct {
	cfg ClientConfig
	log *slog.Logger

	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer
	seq    int64
}

// NewClient creates a client. Dialing is lazy and happens on Connect or the
// first Send.
func NewClient(cfg ClientConfig) *Client {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultClientDialTimeout
	}
	return &Client{cfg: cfg, log: cfg.Logger}
}

// SetAgentPID updates the agent PID and start-time token carried in hello.
// It must be called before the first successful connection.
func (c *Client) SetAgentPID(pid int, start string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.Hello.AgentPID = pid
	c.cfg.Hello.AgentStart = start
}

// Close closes the current connection, if any.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

func (c *Client) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.reader = nil
		c.writer = nil
	}
}

// Connect establishes the connection and performs the hello exchange.
func (c *Client) Connect() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectLocked()
}

func (c *Client) connectLocked() error {
	if c.conn != nil {
		return nil
	}
	if c.cfg.SocketPath == "" {
		return errors.New("adapter client: empty socket path")
	}
	conn, err := net.DialTimeout("unix", c.cfg.SocketPath, c.cfg.DialTimeout)
	if err != nil {
		return err
	}
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, c.cfg.SocketPath); err != nil {
			_ = conn.Close()
			return err
		}
	}
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	_ = conn.SetDeadline(time.Now().Add(c.cfg.DialTimeout))
	hello := c.cfg.Hello
	if len(hello.Signals) == 0 {
		hello.Signals = []string{SignalHeartbeat, SignalProcess, SignalRuntime}
	}
	reply, err := roundTrip(conn, reader, writer, &hello)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if reply == nil || !reply.OK {
		_ = conn.Close()
		if reply != nil {
			return &RejectError{Rejected: reply.Rejected, Reason: reply.Reason}
		}
		return errors.New("adapter client: hello rejected")
	}
	_ = conn.SetDeadline(time.Time{})
	c.conn = conn
	c.reader = reader
	c.writer = writer
	return nil
}

// Send writes one message and reads its reply, reconnecting once if the
// existing connection failed (for example because the endpoint restarted).
func (c *Client) Send(msg Message) (*Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if c.conn == nil {
			if err := c.connectLocked(); err != nil {
				return nil, err
			}
		}
		reply, err := roundTrip(c.conn, c.reader, c.writer, msg)
		if err == nil {
			if reply == nil || !reply.OK {
				if reply == nil {
					return nil, errors.New("adapter client: empty reply")
				}
				return reply, &RejectError{Rejected: reply.Rejected, Reason: reply.Reason}
			}
			return reply, nil
		}
		lastErr = err
		c.closeLocked()
	}
	return nil, lastErr
}

func roundTrip(conn net.Conn, reader *bufio.Reader, writer *bufio.Writer, msg Message) (*Reply, error) {
	data, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(DefaultClientDialTimeout))
	if _, err := writer.Write(append(data, '\n')); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(DefaultClientDialTimeout))
	line, err := readLineLimited(reader, MaxLineBytes)
	if err != nil {
		return nil, err
	}
	var reply Reply
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, fmt.Errorf("adapter client: invalid reply: %w", err)
	}
	return &reply, nil
}

// SendHeartbeat sends a heartbeat with the given state (busy or idle).
func (c *Client) SendHeartbeat(state string) error {
	return c.sendHeartbeat(state, time.Time{}, time.Time{})
}

// SendHeartbeatEvidence sends a heartbeat carrying generic-wrapper output and
// CPU activity timestamps.
func (c *Client) SendHeartbeatEvidence(state string, lastOutputAt, lastCPUChangeAt time.Time) error {
	return c.sendHeartbeat(state, lastOutputAt, lastCPUChangeAt)
}

func (c *Client) sendHeartbeat(state string, lastOutputAt, lastCPUChangeAt time.Time) error {
	c.mu.Lock()
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	h := &Heartbeat{Seq: seq, State: state}
	if !lastOutputAt.IsZero() {
		h.LastOutputAt = lastOutputAt.UTC().Format(time.RFC3339Nano)
	}
	if !lastCPUChangeAt.IsZero() {
		h.LastCPUChangeAt = lastCPUChangeAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := c.Send(h)
	return err
}

// SendProgress sends a progress update.
func (c *Client) SendProgress(p Progress) error {
	_, err := c.Send(&p)
	return err
}

// SendRuntime sends runtime information.
func (c *Client) SendRuntime(rt Runtime) error {
	_, err := c.Send(&rt)
	return err
}

// SendSummary sends a conversation summary.
func (c *Client) SendSummary(text string) error {
	_, err := c.Send(&Summary{Text: text})
	return err
}

// SendWorkItems sends work item references.
func (c *Client) SendWorkItems(items []string) error {
	_, err := c.Send(&WorkItems{Items: items})
	return err
}

// SendOperator sends the operator name.
func (c *Client) SendOperator(name string) error {
	_, err := c.Send(&Operator{Name: name})
	return err
}
