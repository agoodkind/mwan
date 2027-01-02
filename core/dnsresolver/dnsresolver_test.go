package dnsresolver_test

import (
	"context"
	"io/fs"
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/core/dnsresolver"
)

type fakeStore struct {
	bootID string
	files  map[string][]byte
}

func (f *fakeStore) BootID() (string, error) {
	return f.bootID, nil
}

func (f *fakeStore) ReadFile(filePath string) ([]byte, error) {
	data, ok := f.files[filePath]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return append([]byte(nil), data...), nil
}

func (f *fakeStore) WriteFile(
	filePath string,
	content []byte,
	_ fs.FileMode,
) (bool, error) {
	f.files[filePath] = append([]byte(nil), content...)

	return true, nil
}

type fakeLinks struct {
	byIndex map[int]dnsresolver.LinkInfo
}

func (f *fakeLinks) LinkByIndex(
	index int,
) (dnsresolver.LinkInfo, bool, error) {
	info, ok := f.byIndex[index]

	return info, ok, nil
}

type fakeResolved struct {
	dnsByLink     map[int][]dnsresolver.DNS
	domainsByLink map[int][]dnsresolver.Domain
	openCount     int
}

func (f *fakeResolved) Open() (dnsresolver.ResolvedClient, error) {
	f.openCount++

	return f, nil
}

func (f *fakeResolved) DNS(
	_ context.Context,
	index int,
) ([]dnsresolver.DNS, error) {
	return append([]dnsresolver.DNS(nil), f.dnsByLink[index]...), nil
}

func (f *fakeResolved) SetDNS(
	_ context.Context,
	index int,
	values []dnsresolver.DNS,
) error {
	f.dnsByLink[index] = append([]dnsresolver.DNS(nil), values...)

	return nil
}

func (f *fakeResolved) Domains(
	_ context.Context,
	index int,
) ([]dnsresolver.Domain, error) {
	return append([]dnsresolver.Domain(nil), f.domainsByLink[index]...), nil
}

func (f *fakeResolved) SetDomains(
	_ context.Context,
	index int,
	values []dnsresolver.Domain,
) error {
	f.domainsByLink[index] = append([]dnsresolver.Domain(nil), values...)

	return nil
}

func (f *fakeResolved) Close() error { return nil }

func TestOwnershipReconcileAppliesRestoresAndPreservesExternal(
	t *testing.T,
) {
	t.Parallel()

	origAddr := netip.MustParseAddr("192.0.2.1").AsSlice()
	wantAddr := netip.MustParseAddr("192.0.2.53").AsSlice()
	extAddr := netip.MustParseAddr("198.51.100.53").AsSlice()

	store := &fakeStore{
		bootID: "boot-1",
		files:  map[string][]byte{},
	}
	links := &fakeLinks{
		byIndex: map[int]dnsresolver.LinkInfo{
			7: {Index: 7, Name: "wan0", Identity: "mac:02:00:5e:00:53:07"},
		},
	}
	resolved := &fakeResolved{
		dnsByLink: map[int][]dnsresolver.DNS{
			7: {{Family: 2, Address: origAddr}},
		},
		domainsByLink: map[int][]dnsresolver.Domain{},
	}

	owner, err := dnsresolver.NewOwnership(
		"/run/mwan/resolved.json",
		dnsresolver.Dependencies{
			Store:  store,
			Links:  links,
			Opener: resolved.Open,
		},
	)
	if err != nil {
		t.Fatalf("NewOwnership: %v", err)
	}

	ctx := context.Background()
	intent := dnsresolver.Intent{
		ConnectionID: "wan-a",
		Name:         "wan0",
		Index:        7,
		Ready:        true,
		DNS:          []dnsresolver.DNS{{Family: 2, Address: wantAddr}},
		Domains:      []dnsresolver.Domain{{Name: "example.test"}},
	}
	if err := owner.Reconcile(ctx, []dnsresolver.Intent{intent}); err != nil {
		t.Fatalf("Reconcile apply: %v", err)
	}

	if len(resolved.dnsByLink[7]) != 1 ||
		string(resolved.dnsByLink[7][0].Address) != string(wantAddr) {
		t.Fatalf("applied DNS = %+v", resolved.dnsByLink[7])
	}

	// Clearing intent restores original DNS when unchanged externally.
	if err := owner.Reconcile(ctx, nil); err != nil {
		t.Fatalf("Reconcile release: %v", err)
	}

	if len(resolved.dnsByLink[7]) != 1 ||
		string(resolved.dnsByLink[7][0].Address) != string(origAddr) {
		t.Fatalf("restored DNS = %+v", resolved.dnsByLink[7])
	}

	// Re-apply then simulate an external change before releasing.
	if err := owner.Reconcile(ctx, []dnsresolver.Intent{intent}); err != nil {
		t.Fatalf("Reconcile reapply: %v", err)
	}

	resolved.dnsByLink[7] = []dnsresolver.DNS{{Family: 2, Address: extAddr}}
	err = owner.Reconcile(ctx, nil)
	if err == nil || !strings.Contains(err.Error(), "external resolver change preserved") {
		t.Fatalf("expected external change preserved error, got %v", err)
	}

	if string(resolved.dnsByLink[7][0].Address) != string(extAddr) {
		t.Fatalf("external DNS overwritten: %+v", resolved.dnsByLink[7])
	}
}
