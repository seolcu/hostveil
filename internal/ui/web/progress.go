package web

import (
	"sync"

	"github.com/seolcu/hostveil/internal/model"
)

// progressTracker keeps the latest state of each domain in the scan in flight.
// The engine drops progress events when the channel is full, so only the latest
// state counts.
type progressTracker struct {
	mu      sync.Mutex
	running bool
	domains map[model.Source]model.ScanEvent
}

// begin marks a scan as started and clears the previous snapshot. It returns
// false when one is already running, which the rescan route answers with a 409.
func (p *progressTracker) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return false
	}
	p.running = true
	p.domains = map[model.Source]model.ScanEvent{}
	return true
}

func (p *progressTracker) update(ev model.ScanEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.domains == nil {
		p.domains = map[model.Source]model.ScanEvent{}
	}
	p.domains[ev.Source] = ev
}

func (p *progressTracker) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = false
}

// snapshot returns whether a scan is running and each seen domain's latest
// state, in AllSources order so the page's list does not reshuffle.
func (p *progressTracker) snapshot() (bool, []model.ScanEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []model.ScanEvent{}
	for _, src := range model.AllSources() {
		if ev, ok := p.domains[src]; ok {
			out = append(out, ev)
		}
	}
	return p.running, out
}
