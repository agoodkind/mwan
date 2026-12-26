// Package yangschema validates JSON configuration documents with libyang.
package yangschema

/*
#cgo pkg-config: libyang
#include <stdlib.h>
#include <libyang/libyang.h>

struct mwan_ly_parse_result {
	struct lyd_node *tree;
	LY_ERR err;
};

static struct mwan_ly_parse_result mwan_ly_parse_json(
	struct ly_ctx *ctx,
	const char *data,
	uint32_t parse_options,
	uint32_t validate_options
) {
	struct mwan_ly_parse_result result;
	result.tree = NULL;
	result.err = lyd_parse_data_mem(
		ctx,
		data,
		LYD_JSON,
		parse_options,
		validate_options,
		&result.tree
	);
	return result;
}

struct mwan_ly_ctx_result {
	struct ly_ctx *ctx;
	LY_ERR err;
};

static struct mwan_ly_ctx_result mwan_ly_ctx_new(
	const char *search_dir,
	uint16_t options
) {
	struct mwan_ly_ctx_result result;
	result.ctx = NULL;
	result.err = ly_ctx_new(search_dir, options, &result.ctx);
	return result;
}

struct mwan_ly_print_result {
	char *data;
	LY_ERR err;
};

static struct mwan_ly_print_result mwan_ly_print_json(
	const struct lyd_node *tree,
	uint32_t options
) {
	struct mwan_ly_print_result result;
	result.data = NULL;
	result.err = lyd_print_mem(&result.data, tree, LYD_JSON, options);
	return result;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"goodkind.io/mwan/daemon/yangpub/schema"
)

// ErrSchemaClosed means the schema was already closed. A closed handle is
// rejected rather than handed back to libyang as a freed context.
var ErrSchemaClosed = errors.New("yangschema: schema is closed")

var (
	errContextCreate  = errors.New("yangschema: ly_ctx_new failed")
	errModuleNoName   = errors.New("yangschema: module file has no name before its revision")
	errModuleLoad     = errors.New("yangschema: load module failed")
	errValidateFailed = errors.New("yangschema: validation failed")
	errPrintFailed    = errors.New("yangschema: print validated JSON failed")
	errObsoleteNode   = errors.New("yangschema: obsolete schema node instantiated in data")
)

// libyang rejects undefined nodes and state nodes.
// libyang validates only modules with data in the document.
const (
	schemaParseOptions    = C.LYD_PARSE_STRICT | C.LYD_PARSE_NO_STATE
	schemaValidateOptions = C.LYD_VALIDATE_PRESENT | C.LYD_VALIDATE_NO_STATE
)

const revisionSeparator = "@"

// Schema is a libyang context containing the loaded YANG modules.
type Schema struct {
	ctx *C.struct_ly_ctx
	// Close does not remove directories supplied to LoadSchema.
	tempDir string
}

// LoadSchema loads modules using schemaDir as the search directory.
//
// Callers pass the directory that stores the installed YANG files. Call
// [Schema.Close] after validation finishes to free the libyang context.
//
// Example:
//
//	Command mwan-daemon validate loads the schema directory
//	/usr/local/share/wanconfig/yang before checking network.json.
func LoadSchema(schemaDir string) (*Schema, error) {
	ctx, err := newContext(schemaDir)
	if err != nil {
		return nil, err
	}

	return &Schema{ctx: ctx, tempDir: ""}, nil
}

func newContext(schemaDir string) (*C.struct_ly_ctx, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer storeErrorsWithoutPrinting()()

	cSearchDir := C.CString(schemaDir)
	defer C.free(unsafe.Pointer(cSearchDir))

	ctxResult := C.mwan_ly_ctx_new(cSearchDir, C.uint16_t(C.LY_CTX_NO_YANGLIBRARY))
	ctx := ctxResult.ctx
	newErr := ctxResult.err
	if lyFailed(newErr) {
		err := fmt.Errorf("%w: %s: libyang code %d", errContextCreate, schemaDir, int(newErr))
		slog.Error(
			"yangschema: context creation failed",
			"schema_dir",
			schemaDir,
			"libyang_code",
			int(newErr),
			"err",
			err,
		)

		return nil, err
	}
	for _, module := range schema.Modules() {
		if err := loadSchemaModule(ctx, module); err != nil {
			C.ly_ctx_destroy(ctx)

			return nil, err
		}
	}

	return ctx, nil
}

// Call the returned function before unlocking the operating system thread.
func storeErrorsWithoutPrinting() func() {
	options := (*C.uint32_t)(C.malloc(C.size_t(unsafe.Sizeof(C.uint32_t(0)))))
	*options = C.LY_LOSTORE_LAST
	previous := C.ly_temp_log_options(options)

	return func() {
		C.ly_temp_log_options(previous)
		C.free(unsafe.Pointer(options))
	}
}

func lyFailed(result C.LY_ERR) bool {
	return result != C.LY_SUCCESS
}

func moduleName(file string) (string, error) {
	base := strings.TrimSuffix(file, filepath.Ext(file))
	name, _, _ := strings.Cut(base, revisionSeparator)
	if name == "" {
		err := fmt.Errorf("%w: %s", errModuleNoName, file)
		slog.Error("yangschema: module name parse failed", "file", file, "err", err)

		return "", err
	}

	return name, nil
}

// loadSchemaModule loads one module from the context's search directory,
// handing libyang a NULL-terminated array of feature names or NULL when the
// module needs none.
func loadSchemaModule(ctx *C.struct_ly_ctx, module schema.Module) error {
	name, err := moduleName(module.File)
	if err != nil {
		return err
	}
	// The load and the read of its error record must run on one operating
	// system thread; see ValidateConfigJSON.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	var cFeatures **C.char
	if len(module.Features) > 0 {
		slotSize := C.size_t(unsafe.Sizeof((*C.char)(nil)))
		block := C.malloc(slotSize * C.size_t(len(module.Features)+1))
		defer C.free(block)
		slots := unsafe.Slice((**C.char)(block), len(module.Features)+1)
		for i, feature := range module.Features {
			slots[i] = C.CString(feature)
			defer C.free(unsafe.Pointer(slots[i]))
		}
		slots[len(module.Features)] = nil
		cFeatures = (**C.char)(block)
	}
	if loaded := C.ly_ctx_load_module(ctx, cName, nil, cFeatures); loaded == nil {
		msg := lastSchemaError(ctx)
		err := fmt.Errorf("%w: %s: %s", errModuleLoad, name, msg)
		slog.Error("yangschema: module load failed", "module", name, "err", err)

		return err
	}

	return nil
}

// ValidateConfigJSON validates a JSON configuration document against the
// loaded YANG modules using libyang.
//
// networkload.ValidateAndDecode and validation commands invoke this method
// before decoding configuration structs. It pins the goroutine to one OS
// thread across parsing and error retrieval because libyang stores error
// records per thread, and it rejects obsolete schema nodes even when
// libyang only emits a warning.
//
// Example:
//
//	A network.json containing an obsolete steering leaf fails validation
//	with an error naming the instantiated node path.
func (s *Schema) ValidateConfigJSON(data []byte) error {
	_, err := s.validateTree(data, false)

	return err
}

// ValidateAndPrintConfigJSON validates a JSON configuration document against
// the loaded YANG modules and prints the validated tree back to JSON with
// schema defaults populated.
//
// Callers decode the returned JSON so schema default values such as
// dataplane, steering weight, OVS timeouts, and BGP peer ports come directly
// from libyang rather than Go fallbacks. Implicit default ietf-ip:forwarding
// leaves are unlinked before printing so omitted forwarding leaves decode as
// nil instead of false.
//
// Example:
//
//	A document omitting steering/weight returns JSON with "weight": 1 while
//	an omitted ietf-ip:ipv6/forwarding leaf stays absent from the output.
func (s *Schema) ValidateAndPrintConfigJSON(data []byte) ([]byte, error) {
	return s.validateTree(data, true)
}

// Close frees the libyang context and removes any temporary schema
// directory.
//
// Calling Close on a nil or already closed handle returns without doing
// work. Errors while removing the temporary directory are logged as
// warnings.
//
// Example:
//
//	After validating /etc/mwan/network.json during startup, the loader
//	calls Close to release the libyang memory allocated for the schema.
func (s *Schema) Close() {
	if s == nil || s.ctx == nil {
		return
	}
	C.ly_ctx_destroy(s.ctx)
	s.ctx = nil
	if s.tempDir == "" {
		return
	}
	if err := os.RemoveAll(s.tempDir); err != nil {
		slog.Warn(
			"yangschema: remove the temporary schema directory failed",
			"dir",
			s.tempDir,
			"err",
			err,
		)
	}
	s.tempDir = ""
}

func (s *Schema) validateTree(data []byte, printJSON bool) ([]byte, error) {
	if s == nil || s.ctx == nil {
		return nil, ErrSchemaClosed
	}
	// libyang keeps its error record per operating system thread, and the
	// parse and the read of its message are two cgo calls. The goroutine is
	// pinned to one thread across both, because a goroutine moved between
	// them reads an empty record and reports a rejection with no cause.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer storeErrorsWithoutPrinting()()

	cData := C.CString(string(data))
	defer C.free(unsafe.Pointer(cData))

	parsed := C.mwan_ly_parse_json(
		s.ctx,
		cData,
		C.uint32_t(schemaParseOptions),
		C.uint32_t(schemaValidateOptions),
	)
	if parsed.tree != nil {
		defer C.lyd_free_all(parsed.tree)
	}
	if lyFailed(parsed.err) {
		msg := lastSchemaError(s.ctx)
		err := fmt.Errorf("%w: %s", errValidateFailed, msg)
		slog.Error("yangschema: validation failed", "detail", msg, "err", err)

		return nil, err
	}
	if obsolete := firstObsoleteNode(parsed.tree); obsolete != nil {
		return nil, obsoleteNodeError(obsolete)
	}
	if !printJSON {
		return nil, nil
	}
	if parsed.tree == nil {
		return []byte("{}"), nil
	}

	unlinkDefaultForwarding(parsed.tree)

	printed := C.mwan_ly_print_json(
		parsed.tree,
		C.uint32_t(C.LYD_PRINT_WITHSIBLINGS|C.LYD_PRINT_WD_ALL),
	)
	if printed.data != nil {
		defer C.free(unsafe.Pointer(printed.data))
	}
	if lyFailed(printed.err) {
		msg := lastSchemaError(s.ctx)
		err := fmt.Errorf("%w: %s", errPrintFailed, msg)
		slog.Error("yangschema: print validated JSON failed", "detail", msg, "err", err)

		return nil, err
	}

	return []byte(C.GoString(printed.data)), nil
}

// unlinkDefaultForwarding removes implicit default ietf-ip:forwarding leaf
// nodes before printing with LYD_PRINT_WD_ALL. RFC 8344 defaults forwarding
// to false, whereas the daemon treats nil as leaving the kernel sysctl
// unchanged and an explicit false as disabling forwarding.
func unlinkDefaultForwarding(first *C.struct_lyd_node) {
	for node := first; node != nil; {
		next := node.next
		if isDefaultIPForwarding(node) {
			C.lyd_free_tree(node)
			node = next

			continue
		}
		unlinkDefaultForwarding(C.lyd_child(node))
		node = next
	}
}

func isDefaultIPForwarding(node *C.struct_lyd_node) bool {
	if node.schema == nil || node.flags&C.LYD_DEFAULT == 0 {
		return false
	}
	if C.GoString(node.schema.name) != "forwarding" {
		return false
	}
	if node.schema.module == nil {
		return false
	}

	return C.GoString(node.schema.module.name) == "ietf-ip"
}

// libyang warns about obsolete nodes but does not reject the document.
// ValidateConfigJSON must reject these nodes. This search returns the first
// obsolete node in depth-first order, or nil if it does not find one.
func firstObsoleteNode(first *C.struct_lyd_node) *C.struct_lyd_node {
	for node := first; node != nil; node = node.next {
		if instantiated(node) && obsoleteSchemaNode(node.schema) != nil {
			return node
		}
		if found := firstObsoleteNode(C.lyd_child(node)); found != nil {
			return found
		}
	}

	return nil
}

// libyang reports obsolete containers and lists only when they have children.
// The document did not set nodes with LYD_DEFAULT. This check excludes those
// nodes when deciding whether the document instantiated an obsolete node.
func instantiated(node *C.struct_lyd_node) bool {
	if node.schema == nil || node.flags&C.LYD_DEFAULT != 0 {
		return false
	}

	return node.schema.nodetype&C.LYD_NODE_INNER == 0 || C.lyd_child(node) != nil
}

// Choices and cases do not appear as data nodes. Obsolete-node validation
// must also check a node's choice and case ancestors. This check returns
// the obsolete schema node, or nil if neither node nor ancestors match.
func obsoleteSchemaNode(schemaNode *C.struct_lysc_node) *C.struct_lysc_node {
	current := schemaNode
	for current != nil {
		if current.flags&C.LYS_STATUS_OBSLT != 0 {
			return current
		}
		current = current.parent
		if current == nil || current.nodetype&(C.LYS_CHOICE|C.LYS_CASE) == 0 {
			return nil
		}
	}

	return nil
}

func obsoleteNodeError(node *C.struct_lyd_node) error {
	cPath := C.lyd_path(node, C.LYD_PATH_STD, nil, 0)
	defer C.free(unsafe.Pointer(cPath))
	schemaNode := obsoleteSchemaNode(node.schema)
	name := C.GoString(schemaNode.name)
	path := C.GoString(cPath)
	err := fmt.Errorf("%w: %q (path %q)", errObsoleteNode, name, path)
	slog.Error("yangschema: obsolete node instantiated", "node", name, "path", path, "err", err)

	return err
}

func lastSchemaError(ctx *C.struct_ly_ctx) string {
	item := C.ly_err_last(ctx)
	if item == nil || item.msg == nil {
		return "libyang reported no message"
	}

	return C.GoString(item.msg)
}
