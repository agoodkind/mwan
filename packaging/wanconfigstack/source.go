package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultSourceBaseURL = "https://codeload.github.com"
	sourceFetchTimeout   = 5 * time.Minute
	sourceDirMode        = 0o755
	sourceDefaultMode    = 0o644
	maxSourceFileBytes   = 128 << 20
)

var (
	errArchiveHTTPStatus = errors.New("unexpected HTTP status downloading source archive")
	errArchivePathEscape = errors.New("source archive member escapes extraction root")
	errArchiveEntryType  = errors.New("unsupported source archive entry type")
	errArchiveFileTooBig = errors.New("source archive member exceeds size limit")
)

func (b *builder) sourceArchiveURL(comp component) string {
	base := b.sourceBaseURL
	if base == "" {
		base = defaultSourceBaseURL
	}

	return strings.TrimRight(base, "/") + "/" + comp.repo + "/tar.gz/" + b.commit(comp)
}

func (b *builder) sourceArchivePath(comp component) string {
	fileName := comp.name + ".tar.gz"
	if comp.how == packagingApkg {
		fileName = comp.name + "-" + b.pinVersion(comp) + ".tar.gz"
	}

	return filepath.Join(b.archiveDir(comp), fileName)
}

// fetchSource downloads the component's immutable commit archive over HTTPS
// and unpacks it into the component's source directory.
func (b *builder) fetchSource(ctx context.Context, comp component) (string, error) {
	archiveDir := b.archiveDir(comp)
	if err := os.RemoveAll(archiveDir); err != nil {
		return "", b.fail(ctx, "clear archive dir", err, slog.String("dir", archiveDir))
	}

	if err := os.MkdirAll(archiveDir, sourceDirMode); err != nil {
		return "", b.fail(ctx, "create archive dir", err, slog.String("dir", archiveDir))
	}

	archivePath := b.sourceArchivePath(comp)
	downloadURL := b.sourceArchiveURL(comp)
	b.log.InfoContext(
		ctx,
		"wanconfigstack: download source archive",
		"component",
		comp.name,
		"url",
		downloadURL,
		"path",
		archivePath,
	)

	if err := b.downloadFile(ctx, downloadURL, archivePath); err != nil {
		return "", err
	}

	srcDir := b.srcDir(comp)
	if err := b.extractSourceArchive(ctx, archivePath, srcDir); err != nil {
		return "", err
	}

	return archivePath, nil
}

func (b *builder) downloadFile(ctx context.Context, downloadURL string, targetPath string) error {
	client := b.httpClient
	if client == nil {
		client = &http.Client{Timeout: sourceFetchTimeout}
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return b.fail(ctx, "build archive request", err, slog.String("url", downloadURL))
	}

	response, err := client.Do(request)
	if err != nil {
		return b.fail(ctx, "download source archive", err, slog.String("url", downloadURL))
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return b.fail(
			ctx,
			"download source archive",
			fmt.Errorf("%w: HTTP %d", errArchiveHTTPStatus, response.StatusCode),
			slog.String("url", downloadURL),
		)
	}

	output, err := os.Create(filepath.Clean(targetPath))
	if err != nil {
		return b.fail(ctx, "create archive file", err, slog.String("path", targetPath))
	}

	if _, err := io.Copy(output, response.Body); err != nil {
		_ = output.Close()

		return b.fail(ctx, "write archive file", err, slog.String("path", targetPath))
	}

	if err := output.Close(); err != nil {
		return b.fail(ctx, "close archive file", err, slog.String("path", targetPath))
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: archive downloaded",
		"url",
		downloadURL,
		"path",
		targetPath,
	)

	return nil
}

func (b *builder) extractSourceArchive(
	ctx context.Context,
	archivePath string,
	destDir string,
) error {
	if err := os.RemoveAll(destDir); err != nil {
		return b.fail(ctx, "clear source dir", err, slog.String("dir", destDir))
	}

	if err := os.MkdirAll(destDir, sourceDirMode); err != nil {
		return b.fail(ctx, "create source dir", err, slog.String("dir", destDir))
	}

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return b.fail(ctx, "open source root", err, slog.String("dir", destDir))
	}

	defer func() { _ = root.Close() }()

	archiveFile, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return b.fail(ctx, "open source archive", err, slog.String("path", archivePath))
	}

	defer func() { _ = archiveFile.Close() }()

	gzipReader, err := gzip.NewReader(archiveFile)
	if err != nil {
		return b.fail(ctx, "read gzip stream", err, slog.String("path", archivePath))
	}

	defer func() { _ = gzipReader.Close() }()

	tarReader := tar.NewReader(gzipReader)

	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return b.fail(ctx, "read tar header", err, slog.String("path", archivePath))
		}

		if header.Typeflag == tar.TypeXGlobalHeader || header.Typeflag == tar.TypeXHeader {
			continue
		}

		relPath, keep, escaped := stripTopLevelMember(header.Name)
		if escaped {
			return b.fail(
				ctx,
				"validate archive member",
				errArchivePathEscape,
				slog.String("member", header.Name),
			)
		}

		if !keep {
			continue
		}

		if err := b.extractTarEntry(ctx, root, relPath, header, tarReader); err != nil {
			return err
		}
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: source archive extracted",
		"archive",
		archivePath,
		"dir",
		destDir,
	)

	return nil
}

func stripTopLevelMember(memberName string) (string, bool, bool) {
	cleaned := path.Clean(strings.TrimPrefix(memberName, "./"))
	if cleaned == "." || cleaned == "" {
		return "", false, false
	}

	if strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false, true
	}

	_, rest, hasSlash := strings.Cut(cleaned, "/")
	if !hasSlash || rest == "" || rest == "." {
		return "", false, false
	}

	if rest == ".." || strings.HasPrefix(rest, "../") || strings.HasPrefix(rest, "/") {
		return "", false, true
	}

	return rest, true, false
}

func (b *builder) extractTarEntry(
	ctx context.Context,
	root *os.Root,
	relPath string,
	header *tar.Header,
	tarReader io.Reader,
) error {
	switch header.Typeflag {
	case tar.TypeDir:
		if err := root.MkdirAll(relPath, sourceDirMode); err != nil {
			return b.fail(ctx, "create archive directory", err, slog.String("path", relPath))
		}

		return nil

	case tar.TypeReg:
		return b.extractTarFile(ctx, root, relPath, header, tarReader)

	case tar.TypeSymlink:
		return b.extractTarSymlink(ctx, root, relPath, header.Linkname)

	default:
		return b.fail(
			ctx,
			"extract archive entry",
			fmt.Errorf("%w: %d", errArchiveEntryType, header.Typeflag),
			slog.String("path", relPath),
		)
	}
}

func (b *builder) extractTarFile(
	ctx context.Context,
	root *os.Root,
	relPath string,
	header *tar.Header,
	tarReader io.Reader,
) error {
	parent := path.Dir(relPath)
	if parent != "." {
		if err := root.MkdirAll(parent, sourceDirMode); err != nil {
			return b.fail(ctx, "create parent directory", err, slog.String("path", parent))
		}
	}

	perm := header.FileInfo().Mode().Perm()
	if perm == 0 {
		perm = sourceDefaultMode
	}

	output, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return b.fail(ctx, "create extracted file", err, slog.String("path", relPath))
	}

	limited := io.LimitReader(tarReader, maxSourceFileBytes+1)
	written, err := io.Copy(output, limited)
	if err != nil {
		_ = output.Close()

		return b.fail(ctx, "write extracted file", err, slog.String("path", relPath))
	}

	if written > maxSourceFileBytes {
		_ = output.Close()

		return b.fail(
			ctx,
			"write extracted file",
			errArchiveFileTooBig,
			slog.String("path", relPath),
		)
	}

	if err := output.Close(); err != nil {
		return b.fail(ctx, "close extracted file", err, slog.String("path", relPath))
	}

	return nil
}

func (b *builder) extractTarSymlink(
	ctx context.Context,
	root *os.Root,
	relPath string,
	linkTarget string,
) error {
	if strings.HasPrefix(linkTarget, "/") {
		return b.fail(
			ctx,
			"validate symlink target",
			fmt.Errorf("%w: %q", errArchivePathEscape, linkTarget),
			slog.String("path", relPath),
		)
	}

	resolved := path.Clean(path.Join(path.Dir(relPath), linkTarget))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return b.fail(
			ctx,
			"validate symlink target",
			fmt.Errorf("%w: %q", errArchivePathEscape, linkTarget),
			slog.String("path", relPath),
		)
	}

	parent := path.Dir(relPath)
	if parent != "." {
		if err := root.MkdirAll(parent, sourceDirMode); err != nil {
			return b.fail(ctx, "create symlink parent", err, slog.String("path", parent))
		}
	}

	if err := root.Symlink(linkTarget, relPath); err != nil {
		return b.fail(ctx, "create symlink", err, slog.String("path", relPath))
	}

	return nil
}
