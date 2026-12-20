package bgp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
)

var errSessionNotStarted = errors.New("bgp session is not started")

// SetAdvertisement originates or withdraws configured export prefixes when
// the external BGP controller updates session eligibility or backup state.
//
// ExportAlways prefixes are originated while eligible is true; ExportBackup
// prefixes are originated while eligible is true and backupActive[prefix] is
// true. Returns errSessionNotStarted when called before Start, or joins any
// GoBGP AddPath/DeletePath errors.
//
// Example:
//
//	Input:  eligible=true with backupActive true for 2001:db8:2::/48
//	Output: GoBGP originates configured always and backup IPv6 prefixes.
func (s *Session) SetAdvertisement(eligible bool, backupActive map[netip.Prefix]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		s.log.Warn("cannot set advertisement on stopped session", "err", errSessionNotStarted)

		return fmt.Errorf("%w: %q", errSessionNotStarted, s.cfg.Name)
	}

	var reconcileErr error

	for _, rule := range s.cfg.Export {
		wanted := exportAdvertised(rule.Mode, eligible, backupActive[rule.Prefix])
		_, advertised := s.advertised[rule.Prefix]
		if wanted == advertised {
			continue
		}

		if err := s.reconcileExportLocked(rule, wanted); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}

	return reconcileErr
}

func (s *Session) withdrawExportsLocked(ctx context.Context) {
	for _, rule := range s.cfg.Export {
		if _, advertised := s.advertised[rule.Prefix]; !advertised {
			continue
		}

		if err := s.reconcileExportLocked(rule, false); err != nil {
			s.log.ErrorContext(
				ctx,
				"withdraw bgp session prefix after peer loss failed",
				"prefix",
				rule.Prefix,
				"error",
				err,
			)
		}
	}
}

func (s *Session) reconcileExportLocked(rule ExportRule, wanted bool) error {
	if !wanted {
		path, err := withdrawalPath(s.log, rule.Prefix)
		if err != nil {
			return err
		}

		request := apiutil.DeletePathRequest{Paths: []*apiutil.Path{path}}
		if err := s.server.DeletePath(request); err != nil {
			s.log.Error("withdraw bgp session prefix failed", "prefix", rule.Prefix, "error", err)

			return fmt.Errorf("withdraw %s: %w", rule.Prefix, err)
		}

		delete(s.advertised, rule.Prefix)

		return nil
	}

	path, err := exportPath(s.log, s.cfg, rule)
	if err != nil {
		return err
	}

	request := apiutil.AddPathRequest{Paths: []*apiutil.Path{path}}
	if _, err := s.server.AddPath(request); err != nil {
		s.log.Error("advertise bgp session prefix failed", "prefix", rule.Prefix, "error", err)

		return fmt.Errorf("advertise %s: %w", rule.Prefix, err)
	}

	s.advertised[rule.Prefix] = struct{}{}

	return nil
}
