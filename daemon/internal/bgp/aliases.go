package bgp

import "goodkind.io/mwan/core/bgpsession"

type (
	// SessionConfig is the complete configuration of one external BGP session.
	SessionConfig = bgpsession.Config
	// ImportRule accepts learned IPv6 prefixes inside one prefix.
	ImportRule = bgpsession.ImportRule
	// ExportRule configures a session to originate one IPv6 prefix.
	ExportRule = bgpsession.ExportRule
	// ExportMode selects the condition under which a session originates an
	// export prefix.
	ExportMode = bgpsession.ExportMode
	// Community is one standard BGP community in ASN:value form.
	Community = bgpsession.Community
	// LargeCommunity is one large BGP community in
	// global-administrator:local-data-1:local-data-2 form.
	LargeCommunity = bgpsession.LargeCommunity
	// Family lets callers configure session address families without
	// importing bgpsession.
	Family = bgpsession.Family
	// Rejection records one learned prefix with the reason the session did not
	// install that prefix.
	Rejection = bgpsession.Rejection
	// SessionState is a snapshot of one external BGP session.
	SessionState = bgpsession.SessionState
	// LearnedRoute records one accepted internal BGP best path.
	LearnedRoute = bgpsession.LearnedRoute
	// LearnedRouteSink receives deterministic snapshots of accepted internal
	// BGP best paths.
	LearnedRouteSink = bgpsession.LearnedRouteSink
)

const (
	// FamilyIPv6Unicast selects the ipv6-unicast YANG value, the only
	// supported session family.
	FamilyIPv6Unicast = bgpsession.FamilyIPv6Unicast
	// ExportAlways originates the prefix whenever the session is eligible.
	ExportAlways = bgpsession.ExportAlways
	// ExportBackup originates the prefix only while the session is eligible
	// and the backup path is active.
	ExportBackup = bgpsession.ExportBackup
	// MaxSessionRejections limits the number of rejected prefixes a
	// SessionState reports.
	MaxSessionRejections = bgpsession.MaxSessionRejections
	// LearnedRouteFamilyIPv4 identifies an IPv4 unicast learned route.
	LearnedRouteFamilyIPv4 = bgpsession.LearnedRouteFamilyIPv4
	// LearnedRouteFamilyIPv6 identifies an IPv6 unicast learned route.
	LearnedRouteFamilyIPv6 = bgpsession.LearnedRouteFamilyIPv6
)

// CompareLearnedRoutes orders two learned routes
// deterministically for snapshot comparison.
//
// It orders routes by family, prefix address,
// prefix length, next hop, and peer address.
//
// Example routes in sorted order:
//
//	["10.0.0.0/24", "fd00:10::/48"]
func CompareLearnedRoutes(left, right LearnedRoute) int {
	return bgpsession.CompareLearnedRoutes(left, right)
}
