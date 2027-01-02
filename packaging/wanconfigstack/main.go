// Command wanconfigstack builds pinned Debian packages and verifies their
// runtime bundle. Docker supplies the fixed build tools.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	execrunner "goodkind.io/mwan/packaging/internal/exec"
	osfs "goodkind.io/mwan/packaging/internal/fs"
	"goodkind.io/mwan/packaging/stackspec"
)

type packaging int

const (
	packagingApkg packaging = iota
	packagingNfpm
)

type component struct {
	name        string
	repo        string
	pinVar      string
	commitVar   string
	how         packaging
	cmakeFlags  []string
	description string
	loaderConf  bool
	// Commit pins need the upstream CMake version for Debian package identity.
	versionFromCMake bool
}

const cmakeDisableDocsFlag = "-DWITH_DOCS=OFF"

var components = []component{
	{
		name:             "libyang",
		repo:             "CESNET/libyang",
		pinVar:           "wanconfig_libyang_version",
		commitVar:        "wanconfig_libyang_commit",
		how:              packagingApkg,
		cmakeFlags:       nil,
		description:      "",
		loaderConf:       false,
		versionFromCMake: false,
	},
	{
		name:             "sysrepo",
		repo:             "sysrepo/sysrepo",
		pinVar:           "wanconfig_sysrepo_version",
		commitVar:        "wanconfig_sysrepo_commit",
		how:              packagingApkg,
		cmakeFlags:       nil,
		description:      "",
		loaderConf:       false,
		versionFromCMake: false,
	},
	{
		name:             "libyang-cpp",
		repo:             "CESNET/libyang-cpp",
		pinVar:           "wanconfig_libyang_cpp_version",
		commitVar:        "wanconfig_libyang_cpp_commit",
		how:              packagingNfpm,
		cmakeFlags:       []string{cmakeDisableDocsFlag},
		description:      "C++ bindings for libyang (wanconfig management stack)",
		loaderConf:       true,
		versionFromCMake: false,
	},
	{
		name:             "sysrepo-cpp",
		repo:             "sysrepo/sysrepo-cpp",
		pinVar:           "wanconfig_sysrepo_cpp_version",
		commitVar:        "wanconfig_sysrepo_cpp_commit",
		how:              packagingNfpm,
		cmakeFlags:       []string{cmakeDisableDocsFlag, "-DWITH_EXAMPLES=OFF"},
		description:      "C++ bindings for sysrepo (wanconfig management stack)",
		loaderConf:       false,
		versionFromCMake: false,
	},
	{
		name:             "nghttp2-asio",
		repo:             "nghttp2/nghttp2-asio",
		pinVar:           "",
		commitVar:        "wanconfig_nghttp2_asio_commit",
		how:              packagingNfpm,
		cmakeFlags:       nil,
		description:      "HTTP/2 C++ library over Boost ASIO (wanconfig management stack)",
		loaderConf:       false,
		versionFromCMake: true,
	},
	{
		name:             "rousette",
		repo:             "CESNET/rousette",
		pinVar:           "wanconfig_rousette_version",
		commitVar:        "wanconfig_rousette_commit",
		how:              packagingNfpm,
		cmakeFlags:       []string{cmakeDisableDocsFlag},
		description:      "RESTCONF server over sysrepo (wanconfig management stack)",
		loaderConf:       false,
		versionFromCMake: false,
	},
}

var debianArchs = map[string]string{"amd64": "amd64", "arm64": "arm64"}

var (
	errUnsupportedArch  = errors.New("no Debian architecture mapping")
	errExclusiveModes   = errors.New("-verify, -component, and -bundle-only are mutually exclusive")
	errOutputRequired   = errors.New("-out is required when assembling a bundle")
	errUnknownComponent = errors.New("unknown component")
	errRequiredFlag     = errors.New("required flag is missing")
	errCommitFormat     = errors.New("commit must be a full lowercase 40-hex hash")
	errUnknownPackaging = errors.New("unknown packaging mode")
)

// Debian reserves /usr/local for administrators. The private prefix avoids
// conflicts with distribution libraries under /usr.
const (
	stackPrefix    = stackspec.Prefix
	loaderConfPath = "/etc/ld.so.conf.d/mwan-wanconfig.conf"
	buildRoot      = "/build"
	exitUsageError = 2
)

type builder struct {
	log           *slog.Logger
	pins          map[string]string
	outDir        string
	arch          string
	jobs          int
	sourceBaseURL string
	httpClient    *http.Client
	runner        CommandRunner
	fs            Filesystem
	stderr        io.Writer
	// Later packages require exact versions of their packaged predecessors.
	versions map[string]string
}

func (b *builder) srcDir(
	comp component,
) string {
	return filepath.Join(buildRoot, "src", comp.name)
}

func (b *builder) stageDir(comp component) string {
	return filepath.Join(buildRoot, "stage", comp.name)
}

func (b *builder) pkgDir(
	comp component,
) string {
	return filepath.Join(buildRoot, "pkgs", comp.name)
}
func (b *builder) pin(comp component) string        { return b.pins[comp.pinVar] }
func (b *builder) commit(comp component) string     { return b.pins[comp.commitVar] }
func (b *builder) pinVersion(comp component) string { return strings.TrimPrefix(b.pin(comp), "v") }

type options struct {
	pins         map[string]string
	outDir       string
	verifyBundle string
	component    string
	bundleOnly   bool
}

func parseFlags(log *slog.Logger, args []string) (options, error) {
	flags := flag.NewFlagSet("wanconfigstack", flag.ContinueOnError)
	pins := map[string]*string{}

	for _, comp := range components {
		if comp.pinVar != "" {
			pins[comp.pinVar] = flags.String(comp.pinVar, "", comp.name+" pin")
		}

		pins[comp.commitVar] = flags.String(comp.commitVar, "", comp.name+" pinned commit hash")
	}

	outDir := flags.String(
		"out",
		"",
		"directory that receives the bundle after building or verifying",
	)
	verifyBundle := flags.String(
		"verify",
		"",
		"bundle to install and prove on this system instead of building",
	)
	selected := flags.String(
		"component",
		"",
		"build one component against previously installed packages",
	)
	bundleOnly := flags.Bool(
		"bundle-only",
		false,
		"assemble previously built packages without compiling",
	)
	if err := flags.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			log.Error("wanconfigstack: bad arguments", "err", err)
		}

		return options{}, fmt.Errorf("parse flags: %w", err)
	}

	opts := options{
		pins:         map[string]string{},
		outDir:       *outDir,
		verifyBundle: *verifyBundle,
		component:    *selected,
		bundleOnly:   *bundleOnly,
	}
	if (opts.verifyBundle != "" && (opts.component != "" || opts.bundleOnly)) ||
		(opts.component != "" && opts.bundleOnly) {
		return options{}, errExclusiveModes
	}

	if opts.verifyBundle != "" {
		return opts, nil
	}

	if opts.component == "" && opts.outDir == "" {
		return options{}, errOutputRequired
	}

	if opts.bundleOnly {
		return opts, nil
	}

	required := components
	if opts.component != "" {
		required = nil

		for _, comp := range components {
			if comp.name == opts.component {
				required = append(required, comp)
			}
		}

		if len(required) == 0 {
			return options{}, fmt.Errorf("%w: %q", errUnknownComponent, opts.component)
		}
	}

	if err := validateComponentPins(log, required, pins, opts.pins); err != nil {
		return options{}, err
	}

	return opts, nil
}

func validateComponentPins(
	log *slog.Logger,
	required []component,
	pins map[string]*string,
	dst map[string]string,
) error {
	for _, entry := range required {
		requiredFlags := []string{entry.commitVar}
		if entry.pinVar != "" {
			requiredFlags = append([]string{entry.pinVar}, requiredFlags...)
		}

		for _, name := range requiredFlags {
			value := *pins[name]
			if value == "" {
				err := fmt.Errorf("%w: -%s", errRequiredFlag, name)
				log.Error("wanconfigstack: missing required flag", "flag", name, "err", err)

				return err
			}

			dst[name] = value
		}

		if !commitPattern.MatchString(dst[entry.commitVar]) {
			err := fmt.Errorf(
				"%w: %s got %q",
				errCommitFormat,
				entry.commitVar,
				dst[entry.commitVar],
			)
			log.Error(
				"wanconfigstack: invalid commit pin",
				"flag",
				entry.commitVar,
				"value",
				dst[entry.commitVar],
				"err",
				err,
			)

			return err
		}
	}

	return nil
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (b *builder) build(ctx context.Context) error {
	for _, comp := range components {
		if err := b.buildComponent(ctx, comp); err != nil {
			return err
		}
	}

	return b.assemble(ctx)
}

func (b *builder) assemble(ctx context.Context) error {
	if err := os.MkdirAll(b.outDir, sourceDirMode); err != nil {
		return b.fail(ctx, "create output directory", err)
	}

	if err := b.downloadDistribution(ctx); err != nil {
		return err
	}

	return b.bundle(ctx)
}

func (b *builder) buildComponent(ctx context.Context, comp component) error {
	b.log.InfoContext(
		ctx,
		"wanconfigstack: component",
		"name",
		comp.name,
		"pin",
		b.pin(comp),
		"commit",
		b.commit(comp),
	)
	archivePath, err := b.fetchSource(ctx, comp)
	if err != nil {
		return err
	}

	switch comp.how {
	case packagingApkg:
		return b.apkgBuild(ctx, comp, archivePath)
	case packagingNfpm:
		return b.nfpmBuild(ctx, comp)
	}

	return b.fail(
		ctx,
		"unknown packaging",
		fmt.Errorf("%w: %d", errUnknownPackaging, comp.how),
		slog.String("component", comp.name),
	)
}

func (b *builder) execute(ctx context.Context, opts options) error {
	if opts.verifyBundle != "" {
		if err := b.verify(ctx, opts.verifyBundle); err != nil {
			return err
		}

		if opts.outDir != "" {
			return b.exportVerified(ctx, opts.verifyBundle)
		}

		return nil
	}

	if opts.bundleOnly {
		return b.assemble(ctx)
	}

	if opts.component != "" {
		if err := b.restoreVersions(ctx); err != nil {
			return err
		}

		for _, comp := range components {
			if comp.name == opts.component {
				return b.buildComponent(ctx, comp)
			}
		}

		return b.fail(
			ctx,
			"select component",
			errUnknownComponent,
			slog.String("component", opts.component),
		)
	}

	return b.build(ctx)
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	opts, err := parseFlags(log, os.Args[1:])
	if err != nil {
		log.Error("wanconfigstack: invalid arguments", "err", err)
		os.Exit(exitUsageError)
	}

	arch, ok := debianArchs[runtime.GOARCH]
	if !ok {
		log.Error(
			"wanconfigstack: unsupported architecture",
			"goarch",
			runtime.GOARCH,
			"err",
			errUnsupportedArch,
		)
		os.Exit(exitUsageError)
	}

	stackBuilder := &builder{
		log:           log,
		pins:          opts.pins,
		outDir:        opts.outDir,
		arch:          arch,
		jobs:          runtime.NumCPU(),
		sourceBaseURL: defaultSourceBaseURL,
		httpClient:    &http.Client{Timeout: sourceFetchTimeout},
		runner:        execrunner.NewRunner(),
		fs:            osfs.New(),
		stderr:        os.Stderr,
		versions:      map[string]string{},
	}
	if err := stackBuilder.execute(context.Background(), opts); err != nil {
		os.Exit(1)
	}
}
