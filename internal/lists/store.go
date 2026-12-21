package lists

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"flowcloud-openwrt/internal/config"
)

const (
	maxListSize       = 16 << 20
	maxSectionDomains = 200000
	maxSectionSubnets = 100000
)

// Kind tells how a downloaded list is parsed.
type Kind int

const (
	KindDomains Kind = iota
	KindSubnets
)

// Source is one remote list.
type Source struct {
	URL  string
	Kind Kind
}

// Result is a section's resolved content: its own entries plus every list it
// references.
type Result struct {
	Domains []string
	Subnets []netip.Prefix
	// Missing are sources that have neither a fresh download nor a cached copy.
	Missing []string
}

// Store downloads lists into a cache directory and serves them from there, so
// a router that boots without internet still routes with the last lists.
type Store struct {
	directory string
	client    *http.Client
	mutex     sync.Mutex
	updated   map[string]time.Time
}

func NewStore(directory string, client *http.Client) *Store {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	copied := *client
	prevRedirect := copied.CheckRedirect
	copied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refusing HTTPS to %s redirect", req.URL.Scheme)
		}
		if isBlockedHost(req.URL.Hostname()) {
			return fmt.Errorf("refusing redirect to private host %q", req.URL.Hostname())
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}
	return &Store{directory: directory, client: &copied, updated: map[string]time.Time{}}
}

func isBlockedHost(host string) bool {
	if host == "" {
		return true
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	return false
}

// Sources lists the remote lists a section needs.
func Sources(section *config.Section) ([]Source, []string) {
	var sources []Source
	var unknown []string
	for _, name := range section.CommunityLists {
		preset, ok := LookupPreset(name)
		if !ok {
			unknown = append(unknown, name)
			continue
		}
		sources = append(sources, Source{URL: CommunityBase + preset.Domains, Kind: KindDomains})
		if preset.Subnets != "" {
			sources = append(sources, Source{URL: CommunityBase + preset.Subnets, Kind: KindSubnets})
		}
	}
	for _, url := range section.RemoteDomainLists {
		sources = append(sources, Source{URL: url, Kind: KindDomains})
	}
	for _, url := range section.RemoteSubnetLists {
		sources = append(sources, Source{URL: url, Kind: KindSubnets})
	}
	return sources, unknown
}

func (s *Store) path(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(s.directory, hex.EncodeToString(sum[:12])+".lst")
}

// Fetch downloads one source and replaces the cached copy only when the new
// content is valid and differs, which keeps flash writes rare.
// Returns changed=true when the cached file was created or updated.
func (s *Store) Fetch(ctx context.Context, source Source) error {
	_, err := s.fetch(ctx, source)
	return err
}

func (s *Store) fetch(ctx context.Context, source Source) (bool, error) {
	parsedURL, err := url.Parse(source.URL)
	if err != nil || parsedURL.Host == "" {
		return false, fmt.Errorf("%s: invalid URL", source.URL)
	}
	if parsedURL.Scheme != "https" {
		return false, fmt.Errorf("%s: only https URLs are supported", source.URL)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("User-Agent", "FlowCloud-OpenWrt")
	response, err := s.client.Do(request)
	if err != nil {
		return false, fmt.Errorf("%s: %w", source.URL, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return false, fmt.Errorf("%s: HTTP %d", source.URL, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxListSize+1))
	if err != nil {
		return false, fmt.Errorf("%s: %w", source.URL, err)
	}
	if len(body) > maxListSize {
		return false, fmt.Errorf("%s: list is larger than %d bytes", source.URL, maxListSize)
	}
	if err := validateListBody(source.Kind, body); err != nil {
		return false, fmt.Errorf("%s: %w", source.URL, err)
	}
	path := s.path(source.URL)
	changed := false
	if previous, readErr := os.ReadFile(path); readErr != nil || !bytes.Equal(previous, body) {
		if err := os.MkdirAll(s.directory, 0o755); err != nil {
			return false, err
		}
		tmpFile, err := os.CreateTemp(s.directory, ".lst-*")
		if err != nil {
			return false, err
		}
		tmpPath := tmpFile.Name()
		if _, err := tmpFile.Write(body); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return false, err
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return false, err
		}
		if err := os.Chmod(tmpPath, 0o644); err != nil {
			_ = os.Remove(tmpPath)
			return false, err
		}
		if err := os.Rename(tmpPath, path); err != nil {
			_ = os.Remove(tmpPath)
			return false, err
		}
		changed = true
	}
	s.mutex.Lock()
	s.updated[source.URL] = time.Now()
	s.mutex.Unlock()
	return changed, nil
}

func validateListBody(kind Kind, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("empty list")
	}
	headLen := len(trimmed)
	if headLen > 512 {
		headLen = 512
	}
	head := strings.ToLower(string(trimmed[:headLen]))
	if strings.HasPrefix(head, "<!doctype") || strings.HasPrefix(head, "<html") {
		return errors.New("server returned HTML instead of a list")
	}
	var valid, invalid int
	if kind == KindDomains {
		parsed, bad := config.ParseDomains(string(trimmed))
		valid, invalid = len(parsed), len(bad)
	} else {
		parsed, bad := config.ParsePublicSubnets(string(trimmed))
		valid, invalid = len(parsed), len(bad)
	}
	if valid == 0 {
		return errors.New("list contains no valid entries")
	}
	if total := valid + invalid; total > 0 && invalid*2 > total {
		return fmt.Errorf("too many invalid entries (%d/%d)", invalid, total)
	}
	return nil
}

// FetchAll downloads every source, a few at a time, and returns the errors.
func (s *Store) FetchAll(ctx context.Context, sources []Source) []error {
	errs, _ := s.FetchAllChanged(ctx, sources)
	return errs
}

// FetchAllChanged downloads every source and reports both errors and whether
// any cached list changed on disk.
func (s *Store) FetchAllChanged(ctx context.Context, sources []Source) ([]error, bool) {
	unique := map[string]Source{}
	for _, source := range sources {
		unique[source.URL] = source
	}
	var mutex sync.Mutex
	var errs []error
	changed := false
	var wait sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, source := range unique {
		wait.Add(1)
		go func(source Source) {
			defer wait.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				mutex.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", source.URL, ctx.Err()))
				mutex.Unlock()
				return
			}
			defer func() { <-slots }()
			updated, err := s.fetch(ctx, source)
			mutex.Lock()
			if err != nil {
				errs = append(errs, err)
			} else if updated {
				changed = true
			}
			mutex.Unlock()
		}(source)
	}
	wait.Wait()
	return errs, changed
}

// Prune deletes cached .lst files that do not belong to active sources.
func (s *Store) Prune(active []Source) {
	keep := make(map[string]bool, len(active))
	for _, source := range active {
		keep[filepath.Base(s.path(source.URL))] = true
	}
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".lst") {
			continue
		}
		if !keep[name] {
			_ = os.Remove(filepath.Join(s.directory, name))
		}
	}
}

// Has reports whether a cached copy of the source exists.
func (s *Store) Has(url string) bool {
	_, err := os.Stat(s.path(url))
	return err == nil
}

// Resolve merges a section's own entries with its cached lists.
func (s *Store) Resolve(section *config.Section) Result {
	result := Result{}
	domains := map[string]bool{}
	subnets := map[netip.Prefix]bool{}
	for _, domain := range section.Domains {
		domains[domain] = true
	}
	for _, prefix := range section.Subnets {
		subnets[prefix] = true
	}
	sources, unknown := Sources(section)
	result.Missing = append(result.Missing, unknown...)
	for _, source := range sources {
		data, err := os.ReadFile(s.path(source.URL))
		if err != nil {
			result.Missing = append(result.Missing, source.URL)
			continue
		}
		if source.Kind == KindDomains {
			parsed, _ := config.ParseDomains(string(data))
			for _, domain := range parsed {
				domains[domain] = true
			}
		} else {
			parsed, _ := config.ParsePublicSubnets(string(data))
			for _, prefix := range parsed {
				subnets[prefix] = true
			}
		}
	}
	for domain := range domains {
		result.Domains = append(result.Domains, domain)
	}
	sort.Strings(result.Domains)
	if len(result.Domains) > maxSectionDomains {
		result.Domains = result.Domains[:maxSectionDomains]
	}
	for prefix := range subnets {
		result.Subnets = append(result.Subnets, prefix)
	}
	sort.Slice(result.Subnets, func(i, j int) bool {
		if c := result.Subnets[i].Addr().Compare(result.Subnets[j].Addr()); c != 0 {
			return c < 0
		}
		return result.Subnets[i].Bits() < result.Subnets[j].Bits()
	})
	if len(result.Subnets) > maxSectionSubnets {
		result.Subnets = result.Subnets[:maxSectionSubnets]
	}
	return result
}

// LastUpdate returns when the source was last downloaded in this run.
func (s *Store) LastUpdate(url string) (time.Time, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	when, ok := s.updated[url]
	return when, ok
}

// ErrNoSources is returned when nothing needs downloading.
var ErrNoSources = errors.New("no remote lists")
