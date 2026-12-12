// SPDX-License-Identifier: AGPL-3.0-only

package dataplane

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
)

// The test binary doubles as a fake data plane: run with SCRIM_FAKE_DP=1 it
// serves the protocol on fd 3 the way scrim-dataplane does. That tests the
// launch, handshake and supervision without a Rust build; the real binary
// is exercised by TestRealDataPlane.
func TestMain(m *testing.M) {
	if os.Getenv("SCRIM_FAKE_DP") == "1" {
		os.Exit(fakeDataPlane())
	}
	os.Exit(m.Run())
}

func fakeDataPlane() int {
	var c net.Conn
	if os.Getenv("SCRIM_DP_STDIO") == "1" {
		// Windows: the connection is stdin and stdout, as for the real one.
		c = &stdioConn{}
	} else {
		fd, _ := strconv.Atoi(os.Getenv("SCRIM_DP_FD"))
		var err error
		c, err = net.FileConn(os.NewFile(uintptr(fd), "control"))
		if err != nil {
			return 2
		}
	}
	protocol := Protocol
	if v := os.Getenv("SCRIM_FAKE_PROTOCOL"); v != "" {
		n, _ := strconv.Atoi(v)
		protocol = uint32(n)
	}
	srv := grpc.NewServer()
	pb.RegisterDataPlaneServer(srv, &fake{protocol: protocol, withdraw: os.Getenv("SCRIM_FAKE_WITHDRAW") == "1"})
	closed := make(chan struct{})
	l := &oneConn{c: &notifyConn{Conn: c, closed: closed}, done: make(chan struct{})}
	go func() { _ = srv.Serve(l) }()
	<-closed
	return 0
}

type fake struct {
	pb.UnimplementedDataPlaneServer
	protocol uint32
	// withdraw makes Asks send one ask and withdraw it, when the control
	// plane said it understands withdrawals.
	withdraw bool
	mu       sync.Mutex
	applied  uint64
	canWD    bool
}

func (f *fake) Hello(_ context.Context, r *pb.HelloRequest) (*pb.HelloResponse, error) {
	f.mu.Lock()
	f.canWD = r.GetAskWithdraw()
	f.mu.Unlock()
	return &pb.HelloResponse{Protocol: f.protocol, DataPlaneVersion: "fake", Pid: uint32(os.Getpid())}, nil
}

func (f *fake) ApplySnapshot(_ context.Context, s *pb.Snapshot) (*pb.ApplySnapshotResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s.GetVersion() <= f.applied {
		return nil, errors.New("stale")
	}
	f.applied = s.GetVersion()
	return &pb.ApplySnapshotResponse{Protocol: Protocol, AppliedVersion: s.GetVersion(), ValueCount: uint32(len(s.GetValues()))}, nil
}

func (f *fake) Events(_ *pb.EventsRequest, s grpc.ServerStreamingServer[pb.EventBatch]) error {
	if err := s.Send(&pb.EventBatch{Protocol: Protocol, Events: []*pb.Event{{Seq: 1, Kind: pb.EventKind_EVENT_KIND_REDACTION}}}); err != nil {
		return err
	}
	<-s.Context().Done()
	return nil
}

func (f *fake) Asks(s grpc.BidiStreamingServer[pb.AskAnswer, pb.AskRequest]) error {
	f.mu.Lock()
	canWD := f.canWD
	f.mu.Unlock()
	if f.withdraw {
		if !canWD {
			_ = s.Send(&pb.AskRequest{Protocol: Protocol, Id: 30, Rule: "no-withdraw-support"})
			<-s.Context().Done()
			return nil
		}
		dl := time.Now().Add(time.Minute).UnixNano()
		if err := s.Send(&pb.AskRequest{Protocol: Protocol, Id: 20, Rule: "withdraw-me", DeadlineUnixNano: dl}); err != nil {
			return err
		}
		time.Sleep(50 * time.Millisecond)
		if err := s.Send(&pb.AskRequest{Protocol: Protocol, Id: 20, Withdraw: true}); err != nil {
			return err
		}
		<-s.Context().Done()
		return nil
	}
	if err := s.Send(&pb.AskRequest{Protocol: Protocol, Id: 7, Request: &pb.PolicyRequest{Host: "api.github.com"}}); err != nil {
		return err
	}
	a, err := s.Recv()
	if err != nil {
		return err
	}
	if a.GetId() == 7 && a.GetEffect() == pb.Effect_EFFECT_ALLOW {
		_ = s.Send(&pb.AskRequest{Protocol: Protocol, Id: 8, Rule: "answered"})
	}
	<-s.Context().Done()
	return nil
}

func (f *fake) Captures(s grpc.BidiStreamingServer[pb.CaptureResult, pb.CaptureRequest]) error {
	if err := s.Send(&pb.CaptureRequest{Protocol: Protocol, Id: 9, Rule: "issued", Ref: "mem://new#token", Value: []byte("captured-in-test")}); err != nil {
		return err
	}
	r, err := s.Recv()
	if err != nil {
		return err
	}
	if r.GetId() == 9 && r.GetError() == "" {
		_ = s.Send(&pb.CaptureRequest{Protocol: Protocol, Id: 10, Rule: "stored:" + r.GetPlaceholder(), Value: []byte("x")})
	}
	<-s.Context().Done()
	return nil
}

func (f *fake) CertificateChecks(s grpc.BidiStreamingServer[pb.CertificateCheckResult, pb.CertificateCheckRequest]) error {
	if err := s.Send(&pb.CertificateCheckRequest{Protocol: Protocol, Id: 11, Listener: "tls", Chain: [][]byte{[]byte("revoked-leaf")}}); err != nil {
		return err
	}
	r, err := s.Recv()
	if err != nil {
		return err
	}
	if r.GetId() == 11 && !r.GetAccepted() {
		_ = s.Send(&pb.CertificateCheckRequest{Protocol: Protocol, Id: 12, Chain: [][]byte{[]byte("refused:" + r.GetReason())}})
	}
	<-s.Context().Done()
	return nil
}

func (f *fake) Status(context.Context, *pb.StatusRequest) (*pb.StatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.StatusResponse{Protocol: Protocol, Ready: f.applied > 0, AppliedSnapshotVersion: f.applied, CaTrustBundlePem: "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"}, nil
}

// stdioConn is the fake's end of the --stdio connection.
type stdioConn struct{ net.Conn }

func (stdioConn) Read(b []byte) (int, error)  { return os.Stdin.Read(b) }
func (stdioConn) Write(b []byte) (int, error) { return os.Stdout.Write(b) }
func (stdioConn) Close() error                { return os.Stdout.Close() }
func (stdioConn) LocalAddr() net.Addr         { return pipeAddr{} }
func (stdioConn) RemoteAddr() net.Addr        { return pipeAddr{} }
func (stdioConn) SetDeadline(time.Time) error { return nil }

func (stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (stdioConn) SetWriteDeadline(time.Time) error { return nil }

// oneConn is a listener that yields one connection.
type oneConn struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// fakeBinary is this test executable as a data plane image.
func fakeBinary(t *testing.T) Binary {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	img, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return Binary{Image: img, Sum: sha256.Sum256(img), Source: "test"}
}
