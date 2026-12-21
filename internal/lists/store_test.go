package lists

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreValidationAndPrune(t *testing.T) {
	if err := validateListBody(KindDomains, []byte("<!DOCTYPE html><html>blocked</html>")); err == nil {
		t.Fatal("HTML must be rejected")
	}
	if err := validateListBody(KindDomains, []byte("  \n  ")); err == nil {
		t.Fatal("empty list must be rejected")
	}
	if err := validateListBody(KindSubnets, []byte("10.0.0.0/8\n192.168.0.0/16\n")); err == nil {
		t.Fatal("private-only subnet list must be rejected")
	}
	if err := validateListBody(KindSubnets, []byte("1.1.1.1/32\n8.8.8.0/24\n")); err != nil {
		t.Fatalf("valid public subnets rejected: %v", err)
	}

	dir := t.TempDir()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("example.com\nexample.org\n"))
		case "/redir":
			http.Redirect(w, r, "https://127.0.0.1/secret", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	store := NewStore(dir, server.Client())
	if err := store.Fetch(context.Background(), Source{URL: "http://example.com/list.txt", Kind: KindDomains}); err == nil {
		t.Fatal("HTTP list URL must be rejected")
	}
	if err := store.Fetch(context.Background(), Source{URL: server.URL + "/redir", Kind: KindDomains}); err == nil {
		t.Fatal("redirect to loopback must be rejected")
	}
	src := Source{URL: server.URL + "/ok", Kind: KindDomains}
	errs, changed := store.FetchAllChanged(context.Background(), []Source{src})
	if len(errs) != 0 || !changed {
		t.Fatalf("first fetch = errs:%v changed:%v", errs, changed)
	}
	errs, changed = store.FetchAllChanged(context.Background(), []Source{src})
	if len(errs) != 0 || changed {
		t.Fatalf("second identical fetch = errs:%v changed:%v", errs, changed)
	}
	orphan := filepath.Join(dir, "deadbeef.lst")
	_ = os.WriteFile(orphan, []byte("stale.com\n"), 0o644)
	store.Prune([]Source{src})
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan cache file was not pruned")
	}
	if !store.Has(src.URL) {
		t.Fatal("active cache file was pruned")
	}
}
