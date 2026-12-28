package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
)

type UDPOptions struct {
	// Resolver is the DNS server queried through the proxy.
	Resolver netip.AddrPort
	Name     string
	Count    int
	Timeout  time.Duration
}

type UDPReport struct {
	Proxy string `json:"proxy"`
	// Status is relayed, blocked when the proxy accepts UDP but nothing returns, or
	// failed when the association itself was refused.
	Status      string  `json:"status"`
	Code        string  `json:"code,omitempty"`
	Message     string  `json:"message,omitempty"`
	Relay       string  `json:"relay,omitempty"`
	Sent        int     `json:"sent"`
	Received    int     `json:"received"`
	LossPercent float64 `json:"loss_percent"`
	RTTMS       float64 `json:"rtt_ms,omitempty"`
	JitterMS    float64 `json:"jitter_ms,omitempty"`
}

// UDP sends DNS queries through a SOCKS5 association and matches the replies, which
// proves that datagrams travel both ways rather than that the command is accepted.
func (c Client) UDP(ctx context.Context, proxy model.Proxy, options UDPOptions) UDPReport {
	report := UDPReport{Proxy: proxy.SafeURI(), Status: "failed"}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout*time.Duration(options.Count+1))
	defer cancel()
	relay, err := c.Connector.OpenUDP(ctx, proxy)
	if err != nil {
		report.Code, report.Message = Describe(err)
		return report
	}
	defer relay.Close()
	report.Relay = relay.Address.String()
	var samples []float64
	for range options.Count {
		id := uint16(rand.Uint32())
		query := dnsQuery(id, options.Name)
		start := time.Now()
		_ = relay.SetDeadline(start.Add(options.Timeout))
		if err := relay.Send(query, options.Resolver); err != nil {
			report.Code, report.Message = Describe(err)
			break
		}
		report.Sent++
		if answered(relay.Receive, id) {
			samples = append(samples, milliseconds(time.Since(start)))
		}
		if ctx.Err() != nil {
			break
		}
	}
	report.Received = len(samples)
	if report.Sent > 0 {
		report.LossPercent = 100 * float64(report.Sent-report.Received) / float64(report.Sent)
	}
	if report.Received == 0 {
		if report.Sent > 0 {
			report.Status, report.Code, report.Message = "blocked", "udp_no_reply", "the proxy accepted UDP but no reply came back"
		}
		return report
	}
	report.Status, report.Code, report.Message = "relayed", "", ""
	var latency SpeedReport
	summarizeLatency(samples, &latency)
	report.RTTMS, report.JitterMS = latency.LatencyMS, latency.JitterMS
	return report
}

// answered waits for the reply to one query and ignores late replies to others.
func answered(receive func() ([]byte, error), id uint16) bool {
	for {
		payload, err := receive()
		if err != nil {
			var network net.Error
			if errors.As(err, &network) || errors.Is(err, net.ErrClosed) {
				return false
			}
			continue
		}
		if len(payload) >= 12 && binary.BigEndian.Uint16(payload) == id && payload[2]&0x80 != 0 {
			return true
		}
	}
}

// ValidDNSName reports whether name can be encoded in a query.
func ValidDNSName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

func dnsQuery(id uint16, name string) []byte {
	query := binary.BigEndian.AppendUint16(make([]byte, 0, 32+len(name)), id)
	query = append(query, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		query = append(append(query, byte(len(label))), label...)
	}
	return append(query, 0, 0, 1, 0, 1)
}
