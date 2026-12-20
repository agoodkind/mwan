package yangpub

// Publisher operations use sysrepo datastore identifiers and common timeouts.

/*
#cgo pkg-config: sysrepo libyang
#include <sysrepo.h>
#include <libyang/libyang.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"log/slog"
)

// applyTimeoutMS bounds sr_apply_changes so a stuck datastore cannot
// stall the caller indefinitely.
const applyTimeoutMS = 5000

// getTimeoutMS bounds sr_get_item so a stuck datastore cannot stall a
// read indefinitely.
const getTimeoutMS = 5000

var errUnknownDatastore = errors.New("yangpub: unknown datastore")

// datastoreOf maps the package datastore names onto sysrepo's enum.
func datastoreOf(datastore Datastore) (C.sr_datastore_t, error) {
	switch datastore {
	case DatastoreRunning:
		return C.SR_DS_RUNNING, nil
	case DatastoreStartup:
		return C.SR_DS_STARTUP, nil
	case DatastoreOperational:
		return C.SR_DS_OPERATIONAL, nil
	}

	err := fmt.Errorf("%w %q", errUnknownDatastore, string(datastore))
	slog.Error("Cannot use sysrepo datastore", "datastore", datastore, "err", err)

	return C.SR_DS_RUNNING, err
}

// Sysrepo validates imported configuration when it replaces the datastore.
const importParseOptions = C.LYD_PARSE_NO_STATE | C.LYD_PARSE_ONLY | C.LYD_PARSE_STORE_ONLY | C.LYD_PARSE_STRICT
