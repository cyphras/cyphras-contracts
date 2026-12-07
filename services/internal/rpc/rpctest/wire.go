package rpctest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"

	protocol "github.com/stellar/go-stellar-sdk/protocols/rpc"
)

// Wire is a JSON-RPC endpoint over HTTP that records the bodies of the requests it gets and answers
// getHealth and getEvents with an empty chain. A getEvents request that starts a range is answered
// with a cursor inside the range, so a follower sends one more request, with the cursor.
type Wire struct {
	// URL is the endpoint to dial.
	URL string

	latest uint32
	mu     sync.Mutex
	bodies [][]byte
}

// NewWire starts a Wire whose chain has closed ledgers up to latest.
func NewWire(t testing.TB, latest uint32) *Wire {
	t.Helper()
	w := &Wire{latest: latest}
	srv := httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(srv.Close)
	w.URL = srv.URL
	return w
}

func (w *Wire) serve(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	w.mu.Lock()
	w.bodies = append(w.bodies, body)
	w.mu.Unlock()
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			StartLedger uint32 `json:"startLedger"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	var result any
	switch req.Method {
	case "getHealth":
		result = protocol.GetHealthResponse{Status: "healthy", LatestLedger: w.latest, OldestLedger: 1}
	case "getEvents":
		cursor := protocol.Cursor{Ledger: w.latest + 1}
		if req.Params.StartLedger != 0 {
			cursor = protocol.Cursor{Ledger: req.Params.StartLedger, Tx: 1}
		}
		result = protocol.GetEventsResponse{Events: []protocol.EventInfo{}, Cursor: cursor.String(), LatestLedger: w.latest, OldestLedger: 1}
	default:
		http.Error(rw, "unexpected method "+strconv.Quote(req.Method), http.StatusBadRequest)
		return
	}
	reply, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_, _ = rw.Write(reply)
}

// Bodies are the requests received, as sent, in order.
func (w *Wire) Bodies() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][]byte(nil), w.bodies...)
}

// Matches fails the test unless the getEvents requests received, one per line, equal the file at
// path byte for byte.
func (w *Wire) Matches(t testing.TB, path string) {
	t.Helper()
	var got []byte
	for _, b := range w.Bodies() {
		if bytes.Contains(b, []byte(`"method":"getEvents"`)) {
			got = append(append(got, b...), '\n')
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("getEvents requests differ from %s\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}
