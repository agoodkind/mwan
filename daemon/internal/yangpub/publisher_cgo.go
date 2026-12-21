package yangpub

// Gateway installation and daemon operations use this cgo binding to access
// sysrepo.

/*
#cgo pkg-config: sysrepo libyang
#include <stdlib.h>
#include <sysrepo.h>
#include <sysrepo/values.h>
#include <libyang/libyang.h>

extern int yangpubOperCB(sr_session_ctx_t *session, uint32_t sub_id, const char *module_name,
        const char *path, const char *request_xpath, uint32_t operation_id,
        struct lyd_node **parent, void *private_data);
extern int yangpubChangeCB(sr_session_ctx_t *session, uint32_t sub_id, const char *module_name,
        const char *xpath, sr_event_t event, uint32_t request_id, void *private_data);
extern void yangpubNotifCB(sr_session_ctx_t *session, uint32_t sub_id, sr_ev_notif_type_t notif_type,
        struct lyd_node *notif, struct timespec *timestamp, void *private_data);

struct yangpub_parse_result {
        struct lyd_node *tree;
        LY_ERR err;
};

static struct yangpub_parse_result yangpub_parse_data_mem(
        const struct ly_ctx *ctx,
        const char *data,
        LYD_FORMAT format,
        uint32_t parse_options,
        uint32_t validate_options
) {
        struct yangpub_parse_result res;
        res.tree = NULL;
        res.err = lyd_parse_data_mem(ctx, data, format, parse_options, validate_options, &res.tree);
        return res;
}

struct yangpub_subscribe_result {
        sr_subscription_ctx_t *subscription;
        int rc;
};

static struct yangpub_subscribe_result yangpub_oper_get_subscribe(
        sr_session_ctx_t *session,
        const char *module_name,
        const char *path,
        sr_oper_get_items_cb callback,
        void *private_data,
        sr_subscr_options_t opts
) {
        struct yangpub_subscribe_result res;
        res.subscription = NULL;
        res.rc = sr_oper_get_subscribe(
                session,
                module_name,
                path,
                callback,
                private_data,
                opts,
                &res.subscription
        );
        return res;
}

static struct yangpub_subscribe_result yangpub_module_change_subscribe(
        sr_session_ctx_t *session,
        const char *module_name,
        sr_module_change_cb callback,
        sr_subscr_options_t opts
) {
        struct yangpub_subscribe_result res;
        res.subscription = NULL;
        res.rc = sr_module_change_subscribe(
                session,
                module_name,
                NULL,
                callback,
                NULL,
                0,
                opts,
                &res.subscription
        );
        return res;
}

static struct yangpub_subscribe_result yangpub_notif_subscribe_tree(
        sr_session_ctx_t *session,
        const char *module_name,
        sr_event_notif_tree_cb callback,
        void *private_data,
        sr_subscr_options_t opts
) {
        struct yangpub_subscribe_result res;
        const char *xpath = NULL;
        const struct timespec *start_time = NULL;
        const struct timespec *stop_time = NULL;
        res.subscription = NULL;
        res.rc = sr_notif_subscribe_tree(
                session,
                module_name,
                xpath,
                start_time,
                stop_time,
                callback,
                private_data,
                opts,
                &res.subscription
        );
        return res;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"runtime/cgo"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// ErrClosed means the publisher was already closed. Every entry point
// rejects a closed publisher rather than passing a freed connection back
// into sysrepo.
var ErrClosed = errors.New("yangpub: publisher is closed")

// Client is the cgo-backed Publisher over one sysrepo connection.
// Every field below mu is guarded by mu, including the connection itself,
// because Close frees the connection and any later call observes that state.
type Client struct {
	log *slog.Logger

	mu            sync.Mutex
	conn          *C.sr_conn_ctx_t
	closed        bool
	subscriptions []*operSubscription
}

// operSubscription holds everything one registration owns: the
// long-lived session the subscription is tied to, the subscription
// itself, and, for a provider registration, the cgo handle the C
// callback resolves with the C-allocated cell that carries it across the
// language boundary. A module ownership registration carries no handle;
// its cell is nil.
type operSubscription struct {
	session      *C.sr_session_ctx_t
	subscription *C.sr_subscription_ctx_t
	handle       cgo.Handle
	handleCell   unsafe.Pointer
}

// providerReg is the value the C callback recovers through its handle.
type providerReg struct {
	log *slog.Logger
	fn  ProviderFunc
}

// notifReg is the value the notification callback recovers through its
// handle.
type notifReg struct {
	log *slog.Logger
	fn  NotificationFunc
}

// New connects to sysrepo and returns a cgo-backed Client.
//
// Callers verify that the sysrepo group exists unless SR_ENV_RUN_TESTS is
// set, then open one connection shared across sessions until Close runs.
//
// Example:
//
//	Starting mwan-daemon calls New to open a sysrepo connection before
//	registering operational state providers and publishing WANCONFIG data.
func New(log *slog.Logger) (*Client, error) {
	if _, testMode := os.LookupEnv(sysrepoTestModeName); !testMode {
		if _, lookupErr := user.LookupGroup(sysrepoGroupName); lookupErr != nil {
			if _, unknown := errors.AsType[user.UnknownGroupError](lookupErr); unknown {
				log.Error("sysrepo group missing", "group", sysrepoGroupName, "err", lookupErr)

				return nil, errSysrepoGroupMissing
			}
			log.Error("sysrepo group lookup failed", "group", sysrepoGroupName, "err", lookupErr)

			return nil, fmt.Errorf("yangpub: look up group %q: %w", sysrepoGroupName, lookupErr)
		}
	}
	var conn *C.sr_conn_ctx_t
	if rc := C.sr_connect(C.sr_conn_options_t(0), &conn); srFailed(rc) {
		connectErr := srError("sr_connect", rc)
		log.Error("sysrepo connect failed", "err", connectErr)

		return nil, connectErr
	}

	return &Client{
		log:           log,
		mu:            sync.Mutex{},
		conn:          conn,
		closed:        false,
		subscriptions: nil,
	}, nil
}

const (
	sysrepoGroupName    = "sysrepo"
	sysrepoTestModeName = "SR_ENV_RUN_TESTS"
)

var (
	errSysrepoGroupMissing = errors.New(
		"yangpub: group \"" + sysrepoGroupName + "\" does not exist",
	)
	errSysrepoCall     = errors.New("yangpub: sysrepo call failed")
	errLibyangParse    = errors.New("yangpub: libyang parse failed")
	errLibyangPrint    = errors.New("yangpub: lyd_print_mem failed")
	errLibyangNewPath  = errors.New("yangpub: lyd_new_path failed")
	errSysrepoValToStr = errors.New("yangpub: sr_val_to_str returned no value")
)

// RepositoryPath returns the sysrepo repository directory used by this
// process.
//
// Diagnostics and startup checks call RepositoryPath to inspect the path
// resolved from SYSREPO_REPOSITORY_PATH or sysrepo's compiled default.
// Sysrepo caches that path on first lookup, so later environment changes do
// not affect it.
//
// Example:
//
//	When SYSREPO_REPOSITORY_PATH points to a temporary selftest directory,
//	RepositoryPath returns that path for the process lifetime.
func RepositoryPath() string {
	return C.GoString(C.sr_get_repo_path())
}

// srErrorString renders a sysrepo return code as its message.
func srErrorString(returnCode C.int) string {
	return C.GoString(C.sr_strerror(returnCode))
}

// srFailed reports whether a sysrepo call returned anything other than
// success. Every call site reads the same way through it, so no caller
// open-codes the comparison against the success constant.
func srFailed(returnCode C.int) bool {
	return returnCode != C.SR_ERR_OK
}

// srError names the failed sysrepo call and carries its message, so a
// caller returns and logs one value instead of formatting the same text
// twice.
func srError(operation string, returnCode C.int) error {
	err := fmt.Errorf("%w: %s: %s", errSysrepoCall, operation, srErrorString(returnCode))
	slog.Warn("yangpub: sysrepo call failed", "operation", operation, "err", err)

	return err
}

// ImportConfig parses xml and replaces module configuration in datastore.
//
// It acquires the libyang schema context from sysrepo, parses xml into a
// data tree through yangpub_parse_data_mem, and hands ownership of that tree
// to sr_replace_config.
//
// Example:
//
//	Importing rendered WANCONFIG XML replaces the running configuration of
//	module goodkind-mwan-steering in one sysrepo transaction.
func (p *Client) ImportConfig(
	ctx context.Context,
	datastore Datastore,
	module string,
	xml []byte,
) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "import aborted before start", "err", err)

		return fmt.Errorf("yangpub: import aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "import rejected", "err", err)

		return err
	}
	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return err
	}
	defer C.sr_session_stop(session)
	conn := C.sr_session_get_connection(session)
	lyCtx := C.sr_acquire_context(conn)
	defer C.sr_release_context(conn)

	cData := C.CString(string(xml))
	defer C.free(unsafe.Pointer(cData))
	parsed := C.yangpub_parse_data_mem(lyCtx, cData, C.LYD_XML, C.uint32_t(importParseOptions), 0)
	if lyFailed(parsed.err) {
		parseErr := fmt.Errorf("%w: %s: libyang code %d", errLibyangParse, module, int(parsed.err))
		p.log.ErrorContext(ctx, "configuration parse failed", "module", module, "err", parseErr)

		return parseErr
	}
	cModule := C.CString(module)
	defer C.free(unsafe.Pointer(cModule))
	// sr_replace_config takes ownership of tree whether it succeeds or not.
	if returnCode := C.sr_replace_config(
		session,
		cModule,
		parsed.tree,
		C.uint32_t(applyTimeoutMS),
	); srFailed(returnCode) {
		replaceErr := srError("sr_replace_config "+module, returnCode)
		p.log.ErrorContext(
			ctx,
			"sysrepo replace config failed",
			"module",
			module,
			"datastore",
			string(datastore),
			"err",
			replaceErr,
		)

		return replaceErr
	}

	return nil
}

// ConfigMatches compares xml with stored configuration for module.
//
// Both sides are rendered as JSON containing explicitly set nodes, so
// defaults supplied by sysrepo do not produce mismatches.
//
// Example:
//
//	Checking a gateway reload compares candidate WANCONFIG XML against the
//	running datastore before deciding whether to replace the module.
func (p *Client) ConfigMatches(
	ctx context.Context,
	datastore Datastore,
	module string,
	xml []byte,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "comparison aborted before start", "err", err)

		return false, fmt.Errorf("yangpub: comparison aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "comparison rejected", "err", err)

		return false, err
	}
	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return false, err
	}
	defer C.sr_session_stop(session)
	conn := C.sr_session_get_connection(session)
	lyCtx := C.sr_acquire_context(conn)
	defer C.sr_release_context(conn)

	cData := C.CString(string(xml))
	defer C.free(unsafe.Pointer(cData))
	parsed := C.yangpub_parse_data_mem(lyCtx, cData, C.LYD_XML, C.uint32_t(importParseOptions), 0)
	if lyFailed(parsed.err) {
		parseErr := fmt.Errorf("%w: %s: libyang code %d", errLibyangParse, module, int(parsed.err))
		p.log.ErrorContext(ctx, "configuration parse failed", "module", module, "err", parseErr)

		return false, parseErr
	}
	defer C.lyd_free_all(parsed.tree)
	want, err := printTreeJSON(parsed.tree)
	if err != nil {
		return false, err
	}

	cPath := C.CString("/" + module + ":*")
	defer C.free(unsafe.Pointer(cPath))
	var data *C.sr_data_t
	rc := C.sr_get_data(session, cPath, 0, C.uint32_t(getTimeoutMS), C.sr_get_options_t(0), &data)
	if srFailed(rc) {
		getErr := srError("sr_get_data "+module, rc)
		p.log.ErrorContext(ctx, "sysrepo get data failed", "module", module, "err", getErr)

		return false, getErr
	}
	got := ""
	if data != nil {
		defer C.sr_release_data(data)
		if data.tree != nil {
			if got, err = printTreeJSON(data.tree); err != nil {
				return false, err
			}
		}
	}

	return got == want, nil
}

// printTreeJSON prints tree and its siblings as JSON with only explicitly set
// nodes, the printer's default.
func printTreeJSON(tree *C.struct_lyd_node) (string, error) {
	if tree == nil {
		return "", nil
	}
	var printed *C.char
	if lyErr := C.lyd_print_mem(&printed, tree, C.LYD_JSON, C.LYD_PRINT_WITHSIBLINGS); lyFailed(
		lyErr,
	) {
		err := fmt.Errorf("%w: libyang code %d", errLibyangPrint, int(lyErr))
		slog.Warn("yangpub: libyang print failed", "err", err)

		return "", err
	}
	defer C.free(unsafe.Pointer(printed))

	return C.GoString(printed), nil
}

// SetItems sets every item by path in datastore as one change.
//
// It delegates to edit with an empty delete list so callers apply all leaf
// updates in a single sysrepo transaction.
//
// Example:
//
//	Updating hash-mode in the running datastore writes the new leaf path
//	and commits it atomically.
func (p *Client) SetItems(ctx context.Context, datastore Datastore, items []Item) error {
	return p.edit(ctx, datastore, nil, items)
}

// ReplaceItems deletes deletePaths and writes items in one change.
//
// Deletes run non-strict so an absent path does not produce an error,
// allowing callers to clear a subtree written on an earlier run.
//
// Example:
//
//	Republishing WANCONFIG clears the previous steering subtree before
//	writing updated providers in the same sysrepo transaction.
func (p *Client) ReplaceItems(
	ctx context.Context,
	datastore Datastore,
	deletePaths []string,
	items []Item,
) error {
	return p.edit(ctx, datastore, deletePaths, items)
}

// RegisterProvider registers providerFn for xpath inside module.
//
// It opens an operational session and attaches a merge-mode callback so
// sysrepo keeps owned configuration beside live state until Close runs.
//
// Example:
//
//	Registering a live state provider for /goodkind-mwan-steering:state
//	supplies health readouts to NETCONF clients querying that subtree.
func (p *Client) RegisterProvider(
	ctx context.Context,
	module string,
	xpath string,
	providerFn ProviderFunc,
) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "provider registration aborted before start", "err", err)

		return fmt.Errorf("yangpub: registration aborted: %w", err)
	}

	session, err := p.startSession(ctx, C.SR_DS_OPERATIONAL)
	if err != nil {
		return err
	}

	handle := cgo.NewHandle(&providerReg{
		log: p.log,
		fn:  providerFn,
	})
	handleCell := C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0))))
	*(*C.uintptr_t)(handleCell) = C.uintptr_t(handle)

	cModule := C.CString(module)
	cPath := C.CString(xpath)
	// Merge mode keeps whatever the datastore already holds under xpath
	// and grafts the provider's items onto it. Without it sysrepo removes
	// every existing node under the path before the callback runs, which
	// discards the owned configuration an operational read is meant to
	// carry beside the state.
	subResult := C.yangpub_oper_get_subscribe(
		session,
		cModule,
		cPath,
		C.sr_oper_get_items_cb(C.yangpubOperCB),
		handleCell,
		C.sr_subscr_options_t(C.SR_SUBSCR_OPER_MERGE),
	)
	retCode := subResult.rc
	subscription := subResult.subscription
	C.free(unsafe.Pointer(cModule))
	C.free(unsafe.Pointer(cPath))
	if srFailed(retCode) {
		C.free(handleCell)
		handle.Delete()
		C.sr_session_stop(session)
		subscribeErr := srError("sr_oper_get_subscribe "+xpath, retCode)
		p.log.ErrorContext(
			ctx,
			"sysrepo oper subscribe failed",
			"module",
			module,
			"path",
			xpath,
			"err",
			subscribeErr,
		)

		return subscribeErr
	}

	p.mu.Lock()
	p.subscriptions = append(
		p.subscriptions,
		&operSubscription{
			session:      session,
			subscription: subscription,
			handle:       handle,
			handleCell:   handleCell,
		},
	)
	p.mu.Unlock()

	return nil
}

// OwnModule registers a done-only change subscription on module until Close.
//
// Because the subscription uses SR_SUBSCR_DONE_ONLY, sysrepo treats running
// data for module as active and includes it in operational datastore reads
// without invoking change verification callbacks.
//
// Example:
//
//	Owning goodkind-mwan-steering makes its configured providers visible in
//	the operational datastore alongside live health measurements.
func (p *Client) OwnModule(ctx context.Context, module string) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "module ownership aborted before start", "err", err)

		return fmt.Errorf("yangpub: ownership aborted: %w", err)
	}

	session, err := p.startSession(ctx, C.SR_DS_RUNNING)
	if err != nil {
		return err
	}

	cModule := C.CString(module)
	subRes := C.yangpub_module_change_subscribe(
		session,
		cModule,
		C.sr_module_change_cb(C.yangpubChangeCB),
		C.sr_subscr_options_t(C.SR_SUBSCR_DONE_ONLY),
	)
	returnCode := subRes.rc
	subscription := subRes.subscription
	C.free(unsafe.Pointer(cModule))
	if srFailed(returnCode) {
		C.sr_session_stop(session)
		subscribeErr := srError("sr_module_change_subscribe "+module, returnCode)
		p.log.ErrorContext(
			ctx,
			"sysrepo change subscribe failed",
			"module",
			module,
			"err",
			subscribeErr,
		)

		return subscribeErr
	}

	p.mu.Lock()
	p.subscriptions = append(
		p.subscriptions,
		&operSubscription{
			session:      session,
			subscription: subscription,
			handle:       0,
			handleCell:   nil,
		},
	)
	p.mu.Unlock()

	return nil
}

// SendNotification publishes a YANG notification tree to sysrepo.
//
// It builds the root container and leaf values with libyang, then calls
// sr_notif_send_tree without waiting for subscriber callbacks.
//
// Example:
//
//	Sending a link-state transition notification informs connected NETCONF
//	subscribers when provider wan0 becomes unhealthy.
func (p *Client) SendNotification(ctx context.Context, path string, items []Item) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "notification aborted before start", "err", err)

		return fmt.Errorf("yangpub: notification aborted: %w", err)
	}
	session, err := p.startSession(ctx, C.SR_DS_RUNNING)
	if err != nil {
		return err
	}
	defer C.sr_session_stop(session)

	connection := C.sr_session_get_connection(session)
	lyContext := C.sr_acquire_context(connection)
	defer C.sr_release_context(connection)

	cPath := C.CString(path)
	var tree *C.struct_lyd_node
	lyErr := C.lyd_new_path(nil, lyContext, cPath, nil, 0, &tree)
	C.free(unsafe.Pointer(cPath))
	if lyFailed(lyErr) {
		buildErr := fmt.Errorf("%w: %s: libyang code %d", errLibyangNewPath, path, int(lyErr))
		p.log.ErrorContext(ctx, "notification build failed", "path", path, "err", buildErr)

		return buildErr
	}
	defer C.lyd_free_all(tree)

	for _, item := range items {
		cLeaf := C.CString(item.Path)
		cValue := C.CString(item.Value)
		lyErr := C.lyd_new_path(tree, nil, cLeaf, cValue, 0, nil)
		C.free(unsafe.Pointer(cLeaf))
		C.free(unsafe.Pointer(cValue))
		if lyFailed(lyErr) {
			buildErr := fmt.Errorf(
				"%w: %s/%s: libyang code %d",
				errLibyangNewPath,
				path,
				item.Path,
				int(lyErr),
			)
			p.log.ErrorContext(
				ctx,
				"notification build failed",
				"path",
				path,
				"leaf",
				item.Path,
				"err",
				buildErr,
			)

			return buildErr
		}
	}

	// wait=0 publishes without waiting for subscriber callbacks, so the
	// timeout is irrelevant and a slow subscriber cannot slow the sender.
	if rc := C.sr_notif_send_tree(session, tree, 0, 0); srFailed(rc) {
		sendErr := srError("sr_notif_send_tree "+path, rc)
		p.log.ErrorContext(ctx, "notification send failed", "path", path, "err", sendErr)

		return sendErr
	}

	return nil
}

// SubscribeNotifications registers handler for notifications under module.
//
// It starts a running session and stores the cgo handle until Close frees
// the subscription and session.
//
// Example:
//
//	Subscribing during wanconfig-selftest verifies that a notification sent
//	under goodkind-mwan-steering arrives in JSON form.
func (p *Client) SubscribeNotifications(
	ctx context.Context,
	module string,
	handler NotificationFunc,
) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "notification subscription aborted before start", "err", err)

		return fmt.Errorf("yangpub: subscription aborted: %w", err)
	}

	session, err := p.startSession(ctx, C.SR_DS_RUNNING)
	if err != nil {
		return err
	}

	handle := cgo.NewHandle(&notifReg{
		log: p.log,
		fn:  handler,
	})
	handleCell := C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0))))
	*(*C.uintptr_t)(handleCell) = C.uintptr_t(handle)

	cModule := C.CString(module)
	subRes := C.yangpub_notif_subscribe_tree(
		session,
		cModule,
		C.sr_event_notif_tree_cb(C.yangpubNotifCB),
		handleCell,
		C.sr_subscr_options_t(0),
	)
	returnCode := subRes.rc
	subscription := subRes.subscription
	C.free(unsafe.Pointer(cModule))
	if srFailed(returnCode) {
		C.free(handleCell)
		handle.Delete()
		C.sr_session_stop(session)
		subscribeErr := srError("sr_notif_subscribe_tree "+module, returnCode)
		p.log.ErrorContext(
			ctx,
			"sysrepo notification subscribe failed",
			"module",
			module,
			"err",
			subscribeErr,
		)

		return subscribeErr
	}

	p.mu.Lock()
	p.subscriptions = append(
		p.subscriptions,
		&operSubscription{
			session:      session,
			subscription: subscription,
			handle:       handle,
			handleCell:   handleCell,
		},
	)
	p.mu.Unlock()

	return nil
}

// InstallModules installs or updates each YANG model in order.
//
// Modules already present with Update false stay unchanged. Modules marked
// for update run through sr_update_module so their revision advances to the
// file inside searchDirs.
//
// Example:
//
//	Installing embedded models into a fresh sysrepo repository creates the
//	schema needed for goodkind-mwan-steering before importing configuration.
func (p *Client) InstallModules(
	ctx context.Context,
	models []Model,
	searchDirs string,
) ([]ModuleChange, error) {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "module install aborted before start", "err", err)

		return nil, fmt.Errorf("yangpub: install aborted: %w", err)
	}
	conn, err := p.connection()
	if err != nil {
		return nil, err
	}
	cSearch := C.CString(searchDirs)
	defer C.free(unsafe.Pointer(cSearch))
	var changes []ModuleChange
	for _, model := range models {
		base := strings.TrimSuffix(filepath.Base(model.Path), filepath.Ext(model.Path))
		name, _, _ := strings.Cut(base, "@")
		installedRev, installed := implementedRevision(conn, name)
		if installed && !model.Update {
			continue
		}
		text, err := os.ReadFile(model.Path)
		if err != nil {
			readErr := fmt.Errorf(
				"yangpub: the publisher could not read module %q: %w",
				model.Path,
				err,
			)
			p.log.ErrorContext(
				ctx,
				"The module revision read failed.",
				"path",
				model.Path,
				"err",
				readErr,
			)

			return changes, readErr
		}
		revision := newestRevision(text)
		switch {
		case !installed:
			if err := installModule(conn, model, cSearch); err != nil {
				p.log.ErrorContext(
					ctx,
					"sysrepo module install failed",
					"path",
					model.Path,
					"err",
					err,
				)

				return changes, err
			}
			changes = append(
				changes,
				ModuleChange{
					Module:        name,
					Revision:      revision,
					PriorRevision: "",
					Action:        ModuleInstalled,
				},
			)
		case model.Update && revision != "" && installedRev != revision:
			if err := updateModule(conn, model, cSearch); err != nil {
				p.log.ErrorContext(
					ctx,
					"sysrepo module update failed",
					"path",
					model.Path,
					"installed_revision",
					installedRev,
					"err",
					err,
				)

				return changes, err
			}
			changes = append(
				changes,
				ModuleChange{
					Module:        name,
					Revision:      revision,
					PriorRevision: installedRev,
					Action:        ModuleUpdated,
				},
			)
		}
	}

	return changes, nil
}

func newestRevision(text []byte) string {
	revision := ""
	for line := range strings.Lines(string(text)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "revision" {
			continue
		}
		date := strings.Trim(fields[1], `"';{`)
		if _, err := time.Parse(time.DateOnly, date); err == nil && date > revision {
			revision = date
		}
	}

	return revision
}

// implementedRevision reports whether the repository implements the module
// named name, and at which revision. A module present only as another
// module's import is not implemented, so it counts as absent.
func implementedRevision(conn *C.sr_conn_ctx_t, name string) (string, bool) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	lyCtx := C.sr_acquire_context(conn)
	defer C.sr_release_context(conn)
	module := C.ly_ctx_get_module_implemented(lyCtx, cName)
	if module == nil {
		return "", false
	}
	if module.revision == nil {
		return "", true
	}

	return C.GoString(module.revision), true
}

// updateModule replaces an installed module's schema with the file's
// revision.
func updateModule(conn *C.sr_conn_ctx_t, model Model, cSearch *C.char) error {
	cPath := C.CString(model.Path)
	defer C.free(unsafe.Pointer(cPath))
	if rc := C.sr_update_module(conn, cPath, cSearch); srFailed(rc) {
		return srError("sr_update_module "+model.Path, rc)
	}

	return nil
}

// installModule installs one model with its features, handing sysrepo a
// NULL-terminated array of feature names or NULL when there are none.
func installModule(conn *C.sr_conn_ctx_t, model Model, cSearch *C.char) error {
	cPath := C.CString(model.Path)
	defer C.free(unsafe.Pointer(cPath))

	var cFeatures **C.char
	if len(model.Features) > 0 {
		slotSize := C.size_t(unsafe.Sizeof((*C.char)(nil)))
		block := C.malloc(slotSize * C.size_t(len(model.Features)+1))
		defer C.free(block)
		slots := unsafe.Slice((**C.char)(block), len(model.Features)+1)
		for i, feature := range model.Features {
			slots[i] = C.CString(feature)
			defer C.free(unsafe.Pointer(slots[i]))
		}
		slots[len(model.Features)] = nil
		cFeatures = (**C.char)(block)
	}
	if rc := C.sr_install_module(conn, cPath, cSearch, cFeatures); srFailed(rc) {
		return srError("sr_install_module "+model.Path, rc)
	}

	return nil
}

// ExportJSON reads the subtree at xpath in datastore as JSON.
//
// It returns found false when sysrepo has empty data for xpath, and prints
// all sibling nodes with LYD_PRINT_WITHSIBLINGS when data exists.
//
// Example:
//
//	Exporting /goodkind-mwan-steering:steering from the running datastore
//	serializes current gateway configuration for comparison or diagnostics.
func (p *Client) ExportJSON(
	ctx context.Context,
	datastore Datastore,
	xpath string,
) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "export aborted before start", "err", err)

		return "", false, fmt.Errorf("yangpub: export aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "export rejected", "err", err)

		return "", false, err
	}
	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return "", false, err
	}
	defer C.sr_session_stop(session)

	cPath := C.CString(xpath)
	defer C.free(unsafe.Pointer(cPath))
	var data *C.sr_data_t
	rc := C.sr_get_data(session, cPath, 0, C.uint32_t(getTimeoutMS), C.sr_get_options_t(0), &data)
	if srFailed(rc) {
		getErr := srError("sr_get_data "+xpath, rc)
		p.log.ErrorContext(ctx, "sysrepo get data failed", "path", xpath, "err", getErr)

		return "", false, getErr
	}
	if data == nil || data.tree == nil {
		if data != nil {
			C.sr_release_data(data)
		}

		return "", false, nil
	}
	defer C.sr_release_data(data)

	var printed *C.char
	if lyErr := C.lyd_print_mem(
		&printed,
		data.tree,
		C.LYD_JSON,
		C.LYD_PRINT_WITHSIBLINGS,
	); lyFailed(lyErr) {
		return "", false, fmt.Errorf("%w: %s: libyang code %d", errLibyangPrint, xpath, int(lyErr))
	}
	defer C.free(unsafe.Pointer(printed))

	return C.GoString(printed), true, nil
}

// GetItem reads one leaf value by path from datastore.
//
// It returns found false when sysrepo reports SR_ERR_NOT_FOUND so callers
// distinguish missing paths from transport errors.
//
// Example:
//
//	Reading hash-mode during wanconfig-selftest saves the previous leaf
//	value before writing and restoring a temporary test value.
func (p *Client) GetItem(
	ctx context.Context,
	datastore Datastore,
	path string,
) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "read aborted before start", "err", err)

		return "", false, fmt.Errorf("yangpub: read aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "read rejected", "err", err)

		return "", false, err
	}
	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return "", false, err
	}
	defer C.sr_session_stop(session)

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	var value *C.sr_val_t
	rc := C.sr_get_item(session, cPath, C.uint32_t(getTimeoutMS), &value)
	if rc == C.SR_ERR_NOT_FOUND {
		return "", false, nil
	}
	if srFailed(rc) {
		getErr := srError("sr_get_item "+path, rc)
		p.log.ErrorContext(ctx, "sysrepo get failed", "path", path, "err", getErr)

		return "", false, getErr
	}
	defer C.sr_free_val(value)

	printed := C.sr_val_to_str(value)
	if printed == nil {
		return "", false, fmt.Errorf("%w: %s", errSysrepoValToStr, path)
	}
	defer C.free(unsafe.Pointer(printed))

	return C.GoString(printed), true, nil
}

// DeleteItem removes the value at path in datastore and commits it.
//
// It opens a session, calls sr_delete_item, and applies the edit with
// sr_apply_changes before returning.
//
// Example:
//
//	Deleting a temporary selftest leaf restores the running datastore after
//	the selftest finishes when that leaf did not exist beforehand.
func (p *Client) DeleteItem(ctx context.Context, datastore Datastore, path string) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "delete aborted before start", "err", err)

		return fmt.Errorf("yangpub: delete aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "delete rejected", "err", err)

		return err
	}
	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return err
	}
	defer C.sr_session_stop(session)

	cPath := C.CString(path)
	rc := C.sr_delete_item(session, cPath, C.sr_edit_options_t(0))
	C.free(unsafe.Pointer(cPath))
	if srFailed(rc) {
		deleteErr := srError("sr_delete_item "+path, rc)
		p.log.ErrorContext(ctx, "sysrepo delete failed", "path", path, "err", deleteErr)

		return deleteErr
	}
	if rc := C.sr_apply_changes(session, C.uint32_t(applyTimeoutMS)); srFailed(rc) {
		applyErr := srError("sr_apply_changes", rc)
		p.log.ErrorContext(ctx, "sysrepo apply failed", "err", applyErr)

		return applyErr
	}

	return nil
}

// Close releases every subscription and disconnects from sysrepo.
//
// Close is safe to call more than once. After the first call sets closed
// to true, subsequent calls return nil without touching the freed handle.
//
// Example:
//
//	Shutting down mwan-daemon calls Close on the sysrepo client so active
//	provider subscriptions unsubscribe cleanly before process exit.
func (p *Client) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()

		return nil
	}
	p.closed = true
	conn := p.conn
	p.conn = nil
	subs := p.subscriptions
	p.subscriptions = nil
	p.mu.Unlock()

	for _, sub := range subs {
		if rc := C.sr_unsubscribe(sub.subscription); srFailed(rc) {
			p.log.Error("sysrepo unsubscribe failed", "err", srError("sr_unsubscribe", rc))
		}
		C.sr_session_stop(sub.session)
		if sub.handleCell != nil {
			C.free(sub.handleCell)
			sub.handle.Delete()
		}
	}
	if rc := C.sr_disconnect(conn); srFailed(rc) {
		disconnectErr := srError("sr_disconnect", rc)
		p.log.Error("sysrepo disconnect failed", "err", disconnectErr)

		return disconnectErr
	}

	return nil
}

// connection returns the live connection, or an error once Close ran.
// The caller takes no lock; connection locks and releases mu itself.
func (p *Client) connection() (*C.sr_conn_ctx_t, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.conn == nil {
		return nil, ErrClosed
	}

	return p.conn, nil
}

// startSession opens a sysrepo session on datastore over the live connection.
func (p *Client) startSession(
	ctx context.Context,
	datastore C.sr_datastore_t,
) (*C.sr_session_ctx_t, error) {
	conn, err := p.connection()
	if err != nil {
		return nil, err
	}
	var session *C.sr_session_ctx_t
	returnCode := C.sr_session_start(conn, datastore, &session)
	if srFailed(returnCode) {
		startErr := srError("sr_session_start", returnCode)
		p.log.ErrorContext(ctx, "sysrepo session start failed", "err", startErr)

		return nil, startErr
	}

	return session, nil
}

// edit is the single write path: open a session on datastore, stage every
// delete and then every set, and apply once.
func (p *Client) edit(
	ctx context.Context,
	datastore Datastore,
	deletePaths []string,
	items []Item,
) error {
	if err := ctx.Err(); err != nil {
		p.log.ErrorContext(ctx, "publish aborted before start", "err", err)

		return fmt.Errorf("yangpub: publish aborted: %w", err)
	}
	srDS, err := datastoreOf(datastore)
	if err != nil {
		p.log.ErrorContext(ctx, "publish rejected", "err", err)

		return err
	}

	session, err := p.startSession(ctx, srDS)
	if err != nil {
		return err
	}
	defer C.sr_session_stop(session)

	for _, path := range deletePaths {
		cPath := C.CString(path)
		rc := C.sr_delete_item(session, cPath, C.sr_edit_options_t(0))
		C.free(unsafe.Pointer(cPath))
		if srFailed(rc) {
			deleteErr := srError("sr_delete_item "+path, rc)
			p.log.ErrorContext(ctx, "sysrepo delete failed", "path", path, "err", deleteErr)

			return deleteErr
		}
	}

	for _, item := range items {
		cPath := C.CString(item.Path)
		cValue := C.CString(item.Value)
		rc := C.sr_set_item_str(session, cPath, cValue, nil, C.sr_edit_options_t(0))
		C.free(unsafe.Pointer(cPath))
		C.free(unsafe.Pointer(cValue))
		if srFailed(rc) {
			setErr := srError("sr_set_item_str "+item.Path, rc)
			p.log.ErrorContext(ctx, "sysrepo set failed", "path", item.Path, "err", setErr)

			return setErr
		}
	}

	if rc := C.sr_apply_changes(session, C.uint32_t(applyTimeoutMS)); srFailed(rc) {
		applyErr := srError("sr_apply_changes", rc)
		p.log.ErrorContext(ctx, "sysrepo apply failed", "err", applyErr)

		return applyErr
	}

	return nil
}
