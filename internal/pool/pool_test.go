package pool

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
)

func proxies(count int) []model.Proxy {
	list := make([]model.Proxy, count)
	for index := range list {
		list[index] = model.Proxy{Protocol: model.ProtocolHTTP, Host: fmt.Sprintf("p%d.example", index), Port: 8080}
	}
	return list
}

func pick(t *testing.T, p *Pool, key string, tried ...*Entry) *Entry {
	t.Helper()
	entry, err := p.Pick(key, tried)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func TestRoundRobinVisitsEveryProxyInOrder(t *testing.T) {
	p := New(proxies(3), Options{})
	for turn := range 6 {
		if got, want := pick(t, p, "").Proxy.Host, fmt.Sprintf("p%d.example", turn%3); got != want {
			t.Fatalf("turn %d: got %s want %s", turn, got, want)
		}
	}
}

func TestStickyKeyKeepsItsProxyUntilItFails(t *testing.T) {
	p := New(proxies(20), Options{})
	first := pick(t, p, "alice")
	for range 50 {
		pick(t, p, "")
		if pick(t, p, "alice") != first {
			t.Fatal("sticky key moved while its proxy was healthy")
		}
	}
	p.Failed(first)
	second := pick(t, p, "alice")
	if second == first {
		t.Fatal("sticky key stayed on a failed proxy")
	}
	p.Succeeded(first, time.Millisecond)
	if pick(t, p, "alice") != first {
		t.Fatal("sticky key did not return to its recovered proxy")
	}
}

func TestCooldownGrowsAndExpires(t *testing.T) {
	now := time.Unix(1000, 0)
	p := New(proxies(1), Options{Cooldown: time.Second, MaxCooldown: 5 * time.Second})
	p.now = func() time.Time { return now }
	entry := p.Entries()[0]
	for _, want := range []time.Duration{1, 2, 4, 5, 5} {
		p.Failed(entry)
		if got := time.Unix(0, entry.downUntil.Load()).Sub(now); got != want*time.Second {
			t.Fatalf("cooldown=%s want %ds", got, want)
		}
	}
	if p.Stats().Available != 0 {
		t.Fatal("cooling proxy reported as available")
	}
	now = now.Add(6 * time.Second)
	if p.Stats().Available != 1 {
		t.Fatal("cooldown never expired")
	}
}

func TestExhaustedPoolOffersTheSoonestRecovery(t *testing.T) {
	p := New(proxies(3), Options{Cooldown: time.Second, MaxCooldown: time.Minute})
	entries := p.Entries()
	for index, entry := range entries {
		for range 3 - index {
			p.Failed(entry)
		}
	}
	if got := pick(t, p, ""); got != entries[2] {
		t.Fatalf("got %s", got.Proxy.Host)
	}
	if _, err := p.Pick("", entries); !errors.Is(err, ErrEmpty) {
		t.Fatalf("err=%v", err)
	}
}

func TestScoredStrategies(t *testing.T) {
	p := New(proxies(3), Options{Strategy: LeastConn})
	entries := p.Entries()
	entries[0].Acquire()
	entries[1].Acquire()
	if pick(t, p, "") != entries[2] {
		t.Fatal("least-conn ignored the idle proxy")
	}
	p = New(proxies(3), Options{Strategy: Fastest})
	entries = p.Entries()
	p.Succeeded(entries[0], 90*time.Millisecond)
	p.Succeeded(entries[1], 10*time.Millisecond)
	if pick(t, p, "") != entries[2] {
		t.Fatal("fastest never measures a new proxy")
	}
	p.Succeeded(entries[2], 50*time.Millisecond)
	if pick(t, p, "") != entries[1] {
		t.Fatal("fastest did not choose the lowest latency")
	}
}

func TestReplaceKeepsCountersOfSurvivors(t *testing.T) {
	list := proxies(3)
	p := New(append(list, list[0]), Options{})
	if len(p.Entries()) != 3 {
		t.Fatal("duplicate proxy was kept")
	}
	survivor := p.Entries()[1]
	p.Succeeded(survivor, time.Millisecond)
	added, removed := p.Replace([]model.Proxy{list[1], {Protocol: model.ProtocolSOCKS5, Host: "new.example", Port: 1080}})
	if added != 1 || removed != 2 || p.Entries()[0] != survivor {
		t.Fatalf("added=%d removed=%d", added, removed)
	}
}

func TestHealthVerdictOutlivesCooldowns(t *testing.T) {
	p := New(proxies(2), Options{})
	bad := p.Entries()[0]
	p.SetHealthy(bad, false)
	for range 4 {
		if pick(t, p, "") == bad {
			t.Fatal("unhealthy proxy was selected")
		}
	}
	p.SetHealthy(bad, true)
	if p.Stats().Available != 2 {
		t.Fatal("recovered proxy is still excluded")
	}
}

func TestConcurrentUse(t *testing.T) {
	p := New(proxies(50), Options{Strategy: Fastest})
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for turn := range 500 {
				entry, err := p.Pick("", nil)
				if err != nil {
					t.Error(err)
					return
				}
				release := entry.Acquire()
				if turn%7 == 0 {
					p.Failed(entry)
				} else {
					p.Succeeded(entry, time.Duration(turn+worker)*time.Microsecond)
				}
				release()
				if turn%100 == 0 {
					p.Replace(proxies(40 + worker))
				}
			}
		})
	}
	wg.Wait()
	if active := p.Stats().Active; active != 0 {
		t.Fatalf("active=%d", active)
	}
}

func BenchmarkPick(b *testing.B) {
	for _, strategy := range []Strategy{RoundRobin, Fastest} {
		b.Run(string(strategy), func(b *testing.B) {
			p := New(proxies(10000), Options{Strategy: strategy})
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					_, _ = p.Pick("", nil)
				}
			})
		})
	}
}
