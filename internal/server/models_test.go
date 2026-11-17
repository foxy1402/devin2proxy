package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"devin2proxy/internal/devin"
	"devin2proxy/internal/pb"
)

// The model list has two sources, and the live one is what makes a promoted model
// work. WHAT THE BUG WAS: the catalogue the dashboard already read said
// swe-2-flash-medium was ungated for this account, but /v1/models answered from
// config.json only, and a request naming it was silently rewritten to the default.
// A client was told its model was in use while a different one ran. These tests pin
// the fix: the live list is advertised and forwarded, and a gated model is neither.

// stubCatalogue is a catalogue with one ungated model, one gated model, one ungated
// model reachable only by alias, and one nameless entry the decoder drops.
func stubCatalogue() []devin.ModelConfig {
	return []devin.ModelConfig{
		{UID: "swe-1-6-slow", Name: "SWE-1.6 Slow"},
		{UID: "swe-2-flash-medium", Name: "SWE-2 Flash Medium"},
		{UID: "swe-2-pro", Name: "SWE-2 Pro", PlanGated: true},
		{UID: "swe-1-6-max", Name: "SWE-1.6 Max", Aliases: []string{"max-effort"}},
	}
}

// catalogueServer builds a server whose catalogue comes from a function rather than
// the network. That is the point of the seam: no test spends quota, and none depends
// on what the provider happens to be promoting today.
func catalogueServer(t *testing.T, fetch func(context.Context) ([]devin.ModelConfig, error), extra Config) *Server {
	t.Helper()
	cfg := Config{
		APIKey:       "sk-devin-test",
		DefaultModel: "swe-1-6-slow",
		Models:       []string{"swe-1-6-slow", "swe-1.6", "swe"},
		Catalogue:    NewModelCatalogue(fetch),
	}
	cfg.Models = append(cfg.Models, extra.Models...)
	cfg.AllowOrigins = extra.AllowOrigins
	return New(cfg, devin.NewClient(devin.Options{MaxConcurrent: 1}))
}

func staticCatalogue(_ context.Context) ([]devin.ModelConfig, error) {
	return stubCatalogue(), nil
}

func advertisedIDs(t *testing.T, srv *Server) []string {
	t.Helper()
	rec := do(srv, http.MethodGet, "/v1/models", "sk-devin-test", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/models = %d (%s)", rec.Code, rec.Body)
	}
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal models: %v (%s)", err, rec.Body)
	}
	out := make([]string, 0, len(body.Data))
	for _, m := range body.Data {
		out = append(out, m.ID)
	}
	return out
}

func TestModelsAdvertisesWhatTheCatalogueUngates(t *testing.T) {
	srv := catalogueServer(t, staticCatalogue, Config{})
	ids := advertisedIDs(t, srv)

	want := map[string]bool{
		// Configuration is always advertised, aliases included.
		"swe-1-6-slow":       true,
		"swe-1.6":            true,
		"swe":                true,
		"swe-2-flash-medium": true, // the promotion this test exists for
		"swe-1-6-max":        true, // ungated, so it is served by name
		"swe-2-pro":          false,
	}
	for id, expect := range want {
		present := false
		for _, got := range ids {
			if got == id {
				present = true
			}
		}
		if present != expect {
			t.Errorf("%q advertised = %v, want %v (list: %v)", id, present, expect, ids)
		}
	}
	// No duplicates: the static list and the catalogue overlap on swe-1-6-slow.
	seen := map[string]int{}
	for _, id := range ids {
		seen[id]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("%q advertised %d times", id, n)
		}
	}
}

func TestModelsDoesNotAdvertiseAPlanGatedModel(t *testing.T) {
	srv := catalogueServer(t, staticCatalogue, Config{})
	for _, id := range advertisedIDs(t, srv) {
		if id == "swe-2-pro" {
			t.Fatal("a plan-gated model was advertised: the backend would refuse it, and a client would read the " +
				"advertisement as a promise")
		}
	}
}

// The resolution rule is the other half of the bug: advertising is useless if a
// request for the advertised model is rewritten to the default.
func TestResolveModelForwardsAnUngatedCatalogueModel(t *testing.T) {
	srv := catalogueServer(t, staticCatalogue, Config{})
	srv.cfg.Catalogue.forceRefresh(context.Background())

	uid, known := srv.resolveModel(context.Background(), "swe-2-flash-medium")
	if uid != "swe-2-flash-medium" {
		t.Fatalf("resolveModel = %q, want the requested model forwarded", uid)
	}
	if !known {
		t.Error("a catalogue model was reported as unknown, which logs a fallback that did not happen")
	}
}

func TestResolveModelForwardsACatalogueAliasAsItsUID(t *testing.T) {
	srv := catalogueServer(t, staticCatalogue, Config{})
	srv.cfg.Catalogue.forceRefresh(context.Background())

	if uid, _ := srv.resolveModel(context.Background(), "max-effort"); uid != "swe-1-6-max" {
		t.Fatalf("resolveModel(alias) = %q, want the uid it names", uid)
	}
}

func TestResolveModelDoesNotForwardAPlanGatedModel(t *testing.T) {
	srv := catalogueServer(t, staticCatalogue, Config{})
	srv.cfg.Catalogue.forceRefresh(context.Background())

	uid, known := srv.resolveModel(context.Background(), "swe-2-pro")
	if uid != srv.cfg.DefaultModel {
		t.Fatalf("resolveModel(gated) = %q, want the default %q", uid, srv.cfg.DefaultModel)
	}
	if known {
		t.Error("a gated model was reported as known; the client is told its request was honoured when it was not")
	}
}

// A catalogue that cannot be read must not take the model list down with it: the
// configuration is the floor, and the old behaviour is the correct fallback.
func TestModelsFallsBackToConfigWhenTheCatalogueFails(t *testing.T) {
	failing := func(context.Context) ([]devin.ModelConfig, error) {
		return nil, errors.New("backend unreachable")
	}
	srv := catalogueServer(t, failing, Config{})
	ids := advertisedIDs(t, srv)
	if len(ids) != 3 {
		t.Fatalf("advertised %v, want exactly the configured three", ids)
	}
	if uid, _ := srv.resolveModel(context.Background(), "swe-2-flash-medium"); uid != "swe-1-6-slow" {
		t.Fatalf("resolveModel without a catalogue = %q, want the default", uid)
	}
}

// A catalogue read that fails after a good one keeps the good one: promotions last
// weeks, so a transient metadata failure must not withdraw the model mid-session.
func TestAFailedRefreshKeepsThePreviousCatalogue(t *testing.T) {
	var fail sync.Mutex
	broken := false
	fetch := func(context.Context) ([]devin.ModelConfig, error) {
		fail.Lock()
		defer fail.Unlock()
		if broken {
			return nil, errors.New("backend unreachable")
		}
		return stubCatalogue(), nil
	}
	srv := catalogueServer(t, fetch, Config{})
	srv.cfg.Catalogue.forceRefresh(context.Background())

	fail.Lock()
	broken = true
	fail.Unlock()
	srv.cfg.Catalogue.forceRefresh(context.Background())

	if uid, _ := srv.resolveModel(context.Background(), "swe-2-flash-medium"); uid != "swe-2-flash-medium" {
		t.Fatalf("a failed refresh withdrew the model: resolveModel = %q", uid)
	}
}

// The whole point, end to end: a request naming the promoted model reaches the
// backend with that uid in chat_model_uid, not the default.
func TestAPromotedModelReachesTheBackendAsItself(t *testing.T) {
	var gotUID string
	var mu sync.Mutex
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		if req := devin.DecodeGetChatMessageRequest(framePayload(t, body)); req != nil {
			mu.Lock()
			gotUID = req.ChatModelUID
			mu.Unlock()
		}
		w.Write(textFrame("ok", 2, true))
		w.Write(endFrame())
	}))
	defer backend.Close()

	srv := New(Config{
		APIKey:       "sk-devin-test",
		DefaultModel: "swe-1-6-slow",
		Models:       []string{"swe-1-6-slow"},
		Catalogue:    NewModelCatalogue(staticCatalogue),
		Creds:        devin.NewPool([]string{"devin-session-token$stub"}, backend.URL),
	}, devin.NewClient(devin.Options{MaxConcurrent: 1}))

	rec := do(srv, http.MethodPost, "/v1/chat/completions", "sk-devin-test",
		`{"model":"swe-2-flash-medium","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d (%s)", rec.Code, rec.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotUID != "swe-2-flash-medium" {
		t.Fatalf("chat_model_uid = %q, want the requested model; the default was substituted silently", gotUID)
	}
}

// framePayload strips the Connect envelope — one flag byte and a big-endian
// 4-byte length — from the first frame of a request body.
func framePayload(t *testing.T, body []byte) []byte {
	t.Helper()
	if len(body) < 5 {
		t.Fatalf("request body is %d bytes, too short for a frame", len(body))
	}
	n := int(body[1])<<24 | int(body[2])<<16 | int(body[3])<<8 | int(body[4])
	if 5+n > len(body) {
		t.Fatalf("frame claims %d bytes, body holds %d", n, len(body)-5)
	}
	return body[5 : 5+n]
}

// Guard the encoder path the stub depends on, so a wire change breaks here with a
// clear message rather than in the middle of an unrelated assertion.
func TestStubCatalogueEncodesWhatTheDecoderExpects(t *testing.T) {
	w := pb.NewWriter()
	w.String(22, "swe-2-flash-medium")
	models := devin.DecodeModelCatalogue(append([]byte{0x0a, byte(len(w.Bytes()))}, w.Bytes()...))
	if len(models) != 1 || models[0].UID != "swe-2-flash-medium" {
		t.Fatalf("decoded %+v", models)
	}
	if !strings.Contains(models[0].UID, "flash") {
		t.Fatal("unreachable")
	}
}

// /v1/models is a cheap call a client may poll while it configures itself, and the
// catalogue is a few hundred kilobytes. The TTL is what keeps the first from
// turning into the second: two reads inside the window are one upstream call.
func TestModelsServesTheCatalogueFromCacheWithinTheTTL(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	fetch := func(context.Context) ([]devin.ModelConfig, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		return stubCatalogue(), nil
	}
	srv := catalogueServer(t, fetch, Config{})

	for i := 0; i < 3; i++ {
		advertisedIDs(t, srv)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Fatalf("the backend was asked %d times for a catalogue served three times; want 1", asked)
	}
}

// A burst of requests on a cold cache must add one upstream call, not one each.
func TestConcurrentColdCatalogueReadsShareOneFetch(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	release := make(chan struct{})
	fetch := func(context.Context) ([]devin.ModelConfig, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		<-release
		return stubCatalogue(), nil
	}
	srv := catalogueServer(t, fetch, Config{})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			advertisedIDs(t, srv)
		}()
	}
	// Let them pile up on the in-flight fetch before it completes.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Fatalf("the backend was asked %d times for one cold cache; want 1", asked)
	}
}

// A catalogue endpoint that cannot answer must not cost every chat request the
// full wait. The failure is remembered for the retry window, so the second request
// falls back immediately instead of waiting on a backend already known to be down.
func TestAFailedCatalogueReadIsNotRetriedOnEveryRequest(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	fetch := func(context.Context) ([]devin.ModelConfig, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		return nil, errors.New("backend unreachable")
	}
	srv := catalogueServer(t, fetch, Config{})

	for i := 0; i < 5; i++ {
		if uid, _ := srv.resolveModel(context.Background(), "swe-2-flash-medium"); uid != "swe-1-6-slow" {
			t.Fatalf("request %d resolved to %q, want the default", i, uid)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 {
		t.Fatalf("the failing backend was asked %d times for 5 requests; want 1 within the retry window", asked)
	}
}
