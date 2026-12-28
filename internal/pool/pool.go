// Package pool selects upstream proxies and remembers which ones are failing.
package pool

import (
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
)

type Strategy string

const (
	RoundRobin Strategy = "round-robin"
	Random     Strategy = "random"
	LeastConn  Strategy = "least-conn"
	Fastest    Strategy = "fastest"
)

// Strategies lists every accepted value for help and errors.
const Strategies = "round-robin, random, least-conn, fastest"

func ParseStrategy(value string) (Strategy, error) {
	switch strategy := Strategy(strings.ToLower(value)); strategy {
	case RoundRobin, Random, LeastConn, Fastest:
		return strategy, nil
	default:
		return "", fmt.Errorf("strategy must be one of %s", Strategies)
	}
}

var ErrEmpty = errors.New("proxy pool is empty")

const (
	latencyWeight = 0.2
	// scoreSample bounds the work of the scored strategies on large pools.
	// Sampling a few candidates balances nearly as well as scanning all of them.
	scoreSample = 16
)

// Entry is one upstream with its live counters. All methods are safe for
// concurrent use.
type Entry struct {
	Proxy model.Proxy

	active    atomic.Int64
	successes atomic.Int64
	failures  atomic.Int64
	streak    atomic.Int64
	latency   atomic.Uint64
	downUntil atomic.Int64
	unhealthy atomic.Bool
}

// Acquire counts one connection in use. The caller must call the returned function
// exactly once when the connection ends.
func (e *Entry) Acquire() func() {
	e.active.Add(1)
	return func() { e.active.Add(-1) }
}

func (e *Entry) observe(latency time.Duration) {
	for {
		old := e.latency.Load()
		next := float64(latency)
		if old != 0 {
			previous := math.Float64frombits(old)
			next = previous + latencyWeight*(next-previous)
		}
		if e.latency.CompareAndSwap(old, math.Float64bits(max(next, 1))) {
			return
		}
	}
}

func (e *Entry) available(now int64) bool {
	return !e.unhealthy.Load() && e.downUntil.Load() <= now
}

type Options struct {
	Strategy Strategy
	// Cooldown is the first pause after a failure. It doubles with every
	// consecutive failure up to MaxCooldown.
	Cooldown    time.Duration
	MaxCooldown time.Duration
}

type Pool struct {
	options Options
	entries atomic.Pointer[[]*Entry]
	cursor  atomic.Uint64
	seed    maphash.Seed
	mu      sync.Mutex
	now     func() time.Time
}

func New(proxies []model.Proxy, options Options) *Pool {
	if options.Strategy == "" {
		options.Strategy = RoundRobin
	}
	if options.Cooldown <= 0 {
		options.Cooldown = 5 * time.Second
	}
	options.MaxCooldown = max(options.MaxCooldown, options.Cooldown)
	p := &Pool{options: options, seed: maphash.MakeSeed(), now: time.Now}
	p.entries.Store(&[]*Entry{})
	p.Replace(proxies)
	return p
}

// Replace swaps the proxy list. Proxies present in both lists keep their counters,
// and connections through removed proxies are left to finish.
func (p *Pool) Replace(proxies []model.Proxy) (added, removed int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	known := make(map[string]*Entry)
	for _, entry := range *p.entries.Load() {
		known[entry.Proxy.FullURI()] = entry
	}
	next := make([]*Entry, 0, len(proxies))
	seen := make(map[string]struct{}, len(proxies))
	for _, proxy := range proxies {
		key := proxy.FullURI()
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		entry := known[key]
		if entry == nil {
			entry = &Entry{Proxy: proxy}
			added++
		} else {
			delete(known, key)
		}
		next = append(next, entry)
	}
	p.entries.Store(&next)
	return added, len(known)
}

func (p *Pool) Entries() []*Entry { return *p.entries.Load() }

// Pick chooses an upstream that is not in tried. A non-empty key always maps to the
// same upstream while it stays available, which is what sticky sessions need.
//
// When every candidate is cooling down it returns the one that recovers first: a
// proxy that failed a moment ago is still a better answer than certain failure.
func (p *Pool) Pick(key string, tried []*Entry) (*Entry, error) {
	entries := *p.entries.Load()
	if len(entries) == 0 {
		return nil, ErrEmpty
	}
	now := p.now().UnixNano()
	usable := func(entry *Entry) bool { return entry.available(now) && !contains(tried, entry) }
	size := uint64(len(entries))
	start := uint64(0)
	switch {
	case key != "":
		start = maphash.String(p.seed, key) % size
	case p.options.Strategy == RoundRobin:
		start = (p.cursor.Add(1) - 1) % size
	default:
		start = rand.Uint64N(size)
	}
	if key == "" && (p.options.Strategy == LeastConn || p.options.Strategy == Fastest) {
		if best := p.best(entries, start, usable); best != nil {
			return best, nil
		}
	} else {
		for offset := range size {
			if entry := entries[(start+offset)%size]; usable(entry) {
				return entry, nil
			}
		}
	}
	var soonest *Entry
	for offset := range size {
		entry := entries[(start+offset)%size]
		if contains(tried, entry) {
			continue
		}
		if soonest == nil || recoversBefore(entry, soonest) {
			soonest = entry
		}
	}
	if soonest == nil {
		return nil, ErrEmpty
	}
	return soonest, nil
}

// recoversBefore ranks proxies that merely cool down ahead of those an active check
// rejected, because the latter have no expected recovery time.
func recoversBefore(left, right *Entry) bool {
	if leftBad, rightBad := left.unhealthy.Load(), right.unhealthy.Load(); leftBad != rightBad {
		return rightBad
	}
	return left.downUntil.Load() < right.downUntil.Load()
}

func (p *Pool) best(entries []*Entry, start uint64, usable func(*Entry) bool) *Entry {
	var best *Entry
	bestScore, sampled := math.Inf(1), 0
	size := uint64(len(entries))
	for offset := range size {
		entry := entries[(start+offset)%size]
		if !usable(entry) {
			continue
		}
		if score := p.score(entry); score < bestScore {
			best, bestScore = entry, score
		}
		if sampled++; sampled == scoreSample {
			break
		}
	}
	return best
}

// score is lower for better candidates. Unmeasured proxies score zero under
// Fastest so that each gets tried before latency decides.
func (p *Pool) score(entry *Entry) float64 {
	active := float64(entry.active.Load())
	if p.options.Strategy == LeastConn {
		return active
	}
	return math.Float64frombits(entry.latency.Load()) * (1 + active)
}

func contains(entries []*Entry, wanted *Entry) bool {
	for _, entry := range entries {
		if entry == wanted {
			return true
		}
	}
	return false
}

// Succeeded records a working connection and clears any cooldown.
func (p *Pool) Succeeded(entry *Entry, latency time.Duration) {
	entry.successes.Add(1)
	entry.streak.Store(0)
	entry.downUntil.Store(0)
	entry.unhealthy.Store(false)
	entry.observe(latency)
}

// Failed records a failure caused by the proxy itself and pauses it.
func (p *Pool) Failed(entry *Entry) {
	entry.failures.Add(1)
	streak := entry.streak.Add(1)
	pause := p.options.Cooldown
	for range min(streak-1, 30) {
		if pause *= 2; pause >= p.options.MaxCooldown {
			pause = p.options.MaxCooldown
			break
		}
	}
	entry.downUntil.Store(p.now().Add(pause).UnixNano())
}

// SetHealthy applies the verdict of an active check. Unlike a cooldown it does not
// expire: only another check or a successful connection changes it.
func (p *Pool) SetHealthy(entry *Entry, healthy bool) {
	entry.unhealthy.Store(!healthy)
	if healthy {
		entry.streak.Store(0)
		entry.downUntil.Store(0)
	}
}

// Stats is an aggregate view that never contains endpoints or credentials.
type Stats struct {
	Size      int   `json:"size"`
	Available int   `json:"available"`
	Active    int64 `json:"active_connections"`
	Successes int64 `json:"successes"`
	Failures  int64 `json:"failures"`
}

func (p *Pool) Stats() Stats {
	entries := p.Entries()
	stats, now := Stats{Size: len(entries)}, p.now().UnixNano()
	for _, entry := range entries {
		if entry.available(now) {
			stats.Available++
		}
		stats.Active += entry.active.Load()
		stats.Successes += entry.successes.Load()
		stats.Failures += entry.failures.Load()
	}
	return stats
}
