package cli

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/mock"
	"github.com/drag-team/netvex-go/internal/model"
)

func (c CLI) mockCmd(args []string) int {
	fs, buf := c.newFlagSet("mock")
	kind := fs.String("kind", "mixed", "server to run: "+mock.Kinds)
	listen := fs.String("listen", "127.0.0.1:8899", "address to listen on")
	auth := fs.String("auth", "", "user:password required from clients; use test values only")
	exitIP := fs.String("exit-ip", "203.0.113.10", "client address the built-in origin reports")
	caOutput := fs.String("ca-output", "", "write the test CA here, for --ca-bundle and --proxy-ca-bundle")
	force := fs.Bool("force", false, "replace an existing CA file")
	latency := fs.Duration("latency", 0, "delay before each connection is served")
	jitter := fs.Duration("jitter", 0, "additional random delay up to this value")
	failRate := fs.Float64("fail-rate", 0, "fraction of connections closed without an answer (0..1)")
	reject := fs.Int("reject-status", 0, "answer every HTTP proxy request with this status, such as 403 or 502")
	hang := fs.Bool("hang", false, "accept connections and never answer")
	dropAfter := fs.Int64("drop-after", 0, "cut each connection after sending this many bytes")
	bandwidth := fs.Int64("bandwidth", 0, "bytes per second sent to each client (0 is unlimited)")
	transparent := fs.Bool("transparent", false, "add X-Forwarded-For and Via, as a leaking proxy does")
	seed := fs.Uint64("seed", 1, "seed for repeatable random faults")
	fs.Usage = usage(fs, "mock [options]", "Run a fake proxy with programmable faults to test clients. It never connects anywhere: a built-in origin answers for every destination.",
		"Origin paths: / echoes the request, /ip, /bytes/N, /status/CODE, /delay/DURATION, /upload.\nUse --kind origin to host an echo service for netvex leak.\n",
		"netvex mock --kind socks5 --latency 200ms --fail-rate 0.1", "netvex mock --ca-output ca.pem --force", "netvex check --allow-private-proxies --ca-bundle ca.pem http://127.0.0.1:8899")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	options := mock.Options{ExitIP: *exitIP, Latency: *latency, Jitter: *jitter, FailRate: *failRate, RejectStatus: *reject, Hang: *hang, DropAfter: *dropAfter, Bandwidth: *bandwidth, Transparent: *transparent, Seed: *seed}
	var err error
	if options.Kind, err = mock.ParseKind(*kind); err != nil {
		return c.usageError(err)
	}
	if fs.NArg() > 0 {
		return c.usageError(errors.New("mock takes no arguments"))
	}
	if _, err := netip.ParseAddr(*exitIP); err != nil {
		return c.usageError(errors.New("exit-ip must be an IP address"))
	}
	if *latency < 0 || *latency > time.Minute || *jitter < 0 || *jitter > time.Minute || !(*failRate >= 0 && *failRate <= 1) || *dropAfter < 0 || *bandwidth < 0 {
		return c.usageError(errors.New("latency and jitter must be at most 1m, fail-rate between 0 and 1, and limits not negative"))
	}
	if *reject != 0 && (*reject < 300 || *reject > 599) {
		return c.usageError(errors.New("reject-status must be between 300 and 599"))
	}
	if *auth != "" {
		user, password, ok := strings.Cut(*auth, ":")
		if !ok || user == "" {
			return c.usageError(errors.New("auth must be user:password"))
		}
		options.Auth = &model.Credentials{Username: user, Password: password}
	}
	server, err := mock.New(options)
	if err != nil {
		return c.operationalError(err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return c.operationalError(err)
	}
	defer listener.Close()
	if *caOutput != "" {
		output, err := openSecureOutput(*caOutput, *force)
		if err != nil {
			return c.operationalError(fmt.Errorf("CA output: %w", err))
		}
		defer output.Abort()
		if err := output.WriteBytes(server.CertificatePEM()); err != nil {
			return c.operationalError(err)
		}
		if err := output.Commit(); err != nil {
			return c.operationalError(err)
		}
	}
	ctx, stop := interruptible()
	defer stop()
	fmt.Fprintf(c.Stderr, "netvex mock %s on %s (testing only, never forwards traffic)\n", options.Kind, server.ProxyURI(listener.Addr().String()))
	err = server.Serve(ctx, listener)
	fmt.Fprintf(c.Stderr, "netvex mock stopped  connections=%d faults=%d\n", server.Accepted.Load(), server.Faults.Load())
	if err != nil {
		return c.operationalError(err)
	}
	return ExitOK
}
