package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"devin2proxy/internal/devin"
)

// The models this proxy serves come from two places: the identifiers in
// config.json, which are stable and may be aliases, and the live catalogue the
// backend answers GetCliModelConfigs with.
//
// The catalogue is authoritative on what the account may actually ask for, and it
// changes without a proxy release: models are promoted to free for weeks at a
// time, and a list built only from config.json silently hides the promoted model
// while every request naming it is rewritten to the configured default. That is a
// worse failure than a wrong answer — the client is told its model is in use while
// a different one runs — so the catalogue is consulted for both the advertised
// list and model resolution.
//
// The catalogue is per account (PlanGated is a property of the plan), and reads
// cost no chat quota. It is fetched with whichever credential the pool offers
// first, the same choice a request would make, which means a pool mixing plans is
// described by one of them rather than by all; a gated model in the first
// account's catalogue is simply not advertised, and a request for it falls back
// exactly as it did before.

const (
	// modelCatalogueTTL is how long a catalogue is reused. Promotions last weeks,
	// so ten minutes is easily current enough while keeping the panel and the
	// model list off the backend's back.
	modelCatalogueTTL = 10 * time.Minute
	// modelCatalogueTimeout bounds one fetch in the background.
	modelCatalogueTimeout = 20 * time.Second
	// modelCatalogueWait bounds how long a client asking for /v1/models, or naming a
	// model it may have been promoted, waits on a cold cache. A client calls this
	// once while configuring, and an answer that arrives after its timeout is no
	// answer at all.
	modelCatalogueWait = 5 * time.Second
	// modelCatalogueRetry is how long a failed read is remembered. Without it, a
	// backend that cannot answer the catalogue would cost every chat request the
	// full wait before falling back — the failure would be paid over and over for
	// something the request path cannot fix. A minute is long enough to stop the
	// pile-up and short enough that a recovered backend is noticed promptly.
	modelCatalogueRetry = time.Minute
)

// ModelCatalogue is the last catalogue this process read. It is kept in memory
// only, and a failed refresh keeps the previous catalogue: a slightly stale list
// of usable models is more useful than none.
type ModelCatalogue struct {
	fetch func(context.Context) ([]devin.ModelConfig, error)

	mu      sync.Mutex
	models  []devin.ModelConfig
	fetched time.Time
	fail    error
	// attempted is when the last read finished, successfully or not. It is what
	// modelCatalogueRetry is measured against.
	attempted time.Time
	// inflight is non-nil while a fetch is running; callers wait on it rather than
	// starting a second one, so a burst of requests adds one upstream call.
	inflight chan struct{}
}

// NewModelCatalogue returns a catalogue source backed by fetch. A nil fetch — or
// leaving Config.Catalogue nil — disables the live list entirely.
func NewModelCatalogue(fetch func(context.Context) ([]devin.ModelConfig, error)) *ModelCatalogue {
	return &ModelCatalogue{fetch: fetch}
}

// refresh reads the catalogue and blocks until it is done, or until an already
// running read finishes, or until ctx is done. The lock is not held across the
// fetch: readers of the previous catalogue must not be made to wait on the
// backend.
func (c *ModelCatalogue) refresh(ctx context.Context) {
	if c == nil || c.fetch == nil {
		return
	}
	c.mu.Lock()
	if ch := c.inflight; ch != nil {
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		return
	}
	ch := make(chan struct{})
	c.inflight = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.inflight = nil
		c.mu.Unlock()
		close(ch)
	}()

	ctx, cancel := context.WithTimeout(ctx, modelCatalogueTimeout)
	defer cancel()
	models, err := c.fetch(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempted = time.Now()
	if err != nil {
		// The previous catalogue, if there is one, stays in place: the models it
		// lists were served a few minutes ago and almost certainly still are.
		c.fail = err
		return
	}
	c.models, c.fetched, c.fail = models, c.attempted, nil
}

// recentlyFailed reports whether the last read failed within the retry window, in
// which case there is no point starting another one yet.
func (c *ModelCatalogue) recentlyFailed(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fail != nil && !c.attempted.IsZero() && now.Sub(c.attempted) < modelCatalogueRetry
}

// fresh reports whether a read happened inside the TTL.
func (c *ModelCatalogue) fresh(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.fetched.IsZero() && now.Sub(c.fetched) <= modelCatalogueTTL
}

// refreshIfStale keeps the cached catalogue current without blocking a chat
// request on a metadata call — with one exception. A cache that has never been
// filled cannot answer at all, and falling through to the static list would rewrite
// a request for a promoted model to the default, which is exactly the silent
// substitution this catalogue exists to prevent. So a cold cache is worth a short
// wait; a stale one is refreshed in the background and the current answer stands.
//
// A read that failed a moment ago is not retried: the backend is already known to
// be unable to answer, and retrying it on every request would turn one metadata
// failure into a wait on all of them.
func (c *ModelCatalogue) refreshIfStale(ctx context.Context) {
	if c == nil || c.fetch == nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	busy := c.inflight != nil
	fetched := c.fetched
	c.mu.Unlock()

	if busy || c.fresh(now) {
		return
	}
	if fetched.IsZero() {
		if !c.recentlyFailed(now) {
			c.Refresh(ctx)
		}
		return
	}
	if c.recentlyFailed(now) {
		return
	}
	go c.refresh(context.Background())
}

// snapshot returns the cached catalogue and when it was read.
func (c *ModelCatalogue) snapshot() ([]devin.ModelConfig, time.Time) {
	if c == nil {
		return nil, time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.models, c.fetched
}

// lookup resolves a name a client asked for against the catalogue. It matches a
// uid exactly and an alias exactly, and reports the entry's uid so an alias is
// forwarded as the model it names. gated reports a match the account's plan does
// not include, which is not forwardable even though the uid is real.
func (c *ModelCatalogue) lookup(name string) (uid string, gated bool, ok bool) {
	models, _ := c.snapshot()
	for _, m := range models {
		if strings.EqualFold(m.UID, name) {
			return m.UID, m.PlanGated, true
		}
	}
	for _, m := range models {
		for _, alias := range m.Aliases {
			if strings.EqualFold(alias, name) {
				return m.UID, m.PlanGated, true
			}
		}
	}
	return "", false, false
}

// unGatedUIDs lists the catalogue's models this account may use, in catalogue
// order. Plan-gated entries are left out: advertising a model the backend will
// refuse turns a clear "unsupported model" into an opaque failed_precondition.
func (c *ModelCatalogue) unGatedUIDs() []string {
	models, _ := c.snapshot()
	out := make([]string, 0, len(models))
	for _, m := range models {
		if m.PlanGated || m.UID == "" {
			continue
		}
		out = append(out, m.UID)
	}
	return out
}

// Refresh reads the catalogue now unless the cached one is still inside the TTL,
// waiting at most modelCatalogueWait. It is what startup calls to have the list in
// hand before the first client asks, and what /v1/models uses to avoid answering
// from a cold cache. Repeated calls are therefore cheap: the TTL bound is what keeps
// a client polling /v1/models from being a client polling the backend.
func (c *ModelCatalogue) Refresh(ctx context.Context) {
	if c == nil {
		return
	}
	if c.fresh(time.Now()) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, modelCatalogueWait)
	defer cancel()
	c.refresh(ctx)
}

// forceRefresh reads the catalogue regardless of the TTL. It exists for a caller
// that has a reason to distrust the cache — a test proving a failed refresh keeps
// the old catalogue — not for the request path.
func (c *ModelCatalogue) forceRefresh(ctx context.Context) {
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, modelCatalogueWait)
	defer cancel()
	c.refresh(ctx)
}

// Allows reports whether the catalogue lists name as a model this account's plan
// does not gate. A uid the catalogue has not been read for is not allowed: the
// caller's static fallback is a better answer than permission based on ignorance.
func (c *ModelCatalogue) Allows(name string) bool {
	if c == nil {
		return false
	}
	_, gated, ok := c.lookup(strings.TrimSpace(name))
	return ok && !gated
}

// Loaded reports whether a catalogue has been read at least once.
func (c *ModelCatalogue) Loaded() bool {
	if c == nil {
		return false
	}
	_, fetched := c.snapshot()
	return !fetched.IsZero()
}
