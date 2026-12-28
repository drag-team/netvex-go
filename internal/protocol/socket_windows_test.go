package protocol

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
)

func TestWinsockErrorsAreClassified(t *testing.T) {
	for number, want := range map[syscall.Errno]string{
		10024: "local_resource_exhausted", 10048: "local_resource_exhausted", 10051: "network_unreachable", 10053: "connection_reset",
		10054: "connection_reset", 10055: "local_resource_exhausted", 10060: "network_timeout", 10061: "connection_refused", 10065: "host_unreachable",
	} {
		wrapped := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connectex", number)}
		var classified *Error
		if !errors.As(classifyNet(model.StageConnect, "proxy_connect", wrapped), &classified) || classified.Code != want {
			t.Errorf("%d: got %+v, want %s", int(number), classified, want)
		}
	}
}

func TestRefusedConnectionIsNamedOnWindows(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	_, err = Connector{ConnectTimeout: 5 * time.Second}.Dial(context.Background(), model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(port)})
	var classified *Error
	if !errors.As(err, &classified) || classified.Code != "connection_refused" {
		t.Fatalf("err=%v", err)
	}
}
