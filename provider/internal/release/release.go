// Package release resolves MWAN archive URLs and checksums from release
// assets.
package release

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

const (
	// Repository publishes the MWAN release assets.
	Repository = "agoodkind/mwan"
	// DefaultBaseURL prefixes asset URLs formatted as <base>/<tag>/<asset>.
	DefaultBaseURL = "https://github.com/" + Repository + "/releases/download"
	// ChecksumsAsset contains archive SHA-256 values in sha256sum format.
	ChecksumsAsset = "checksums.txt"
	// ArchiveMember identifies the executable inside an MWAN daemon archive.
	ArchiveMember = "mwan-daemon"

	// MwanAssetPattern formats the daemon archive name for an architecture.
	MwanAssetPattern = "mwan-daemon_linux_%s.tar.gz"
	// StackAssetPattern formats the stack archive name for an architecture.
	StackAssetPattern = "wanconfig-stack_linux_%s.tar.gz"

	// ArchitectureAMD64 selects x86-64 release assets.
	ArchitectureAMD64 = "amd64"
	// ArchitectureARM64 selects 64-bit ARM release assets.
	ArchitectureARM64 = "arm64"

	sha256HexLength  = 64
	checksumFields   = 2
	maxChecksumsSize = 1 << 20
)

var (
	errInvalidReleaseTag     = errors.New("release tag does not end in -<commit>")
	errMissingChecksumEntry  = errors.New("checksums manifest missing archive entry")
	errUnexpectedHTTPStatus  = errors.New("unexpected HTTP status")
	errMalformedChecksumLine = errors.New("malformed checksum line")
	errInvalidSHA256Hash     = errors.New("invalid SHA-256 hash")
)

// Asset pairs an archive URL with its SHA-256 value from the release manifest.
type Asset struct {
	URL    string
	SHA256 string
}

// Architecture groups the daemon and stack archives for one target.
type Architecture struct {
	Mwan  Asset
	Stack Asset
}

// Architectures lists the CPU architectures required in a release manifest.
//
// Resolve verifies that every returned architecture has both daemon and stack
// archives in ChecksumsAsset. Callers receive a newly allocated slice.
//
// Example:
//
//	targets := release.Architectures()
//	fmt.Println(targets) // [amd64 arm64]
func Architectures() []string {
	return []string{ArchitectureAMD64, ArchitectureARM64}
}

// CommitOf extracts the commit suffix from a release tag.
//
// CommitOf splits on the final hyphen and returns the trailing field without
// validating its hexadecimal format. It logs a warning and returns an error
// wrapping errInvalidReleaseTag when tag lacks a trailing field.
//
// Example:
//
//	commit, err := release.CommitOf("202610050808-b7-b5778cd")
//	if err != nil {
//		return err
//	}
//	fmt.Println(commit) // b5778cd
func CommitOf(tag string) (string, error) {
	index := strings.LastIndex(tag, "-")
	if index < 0 || index == len(tag)-1 {
		slog.Warn("release tag missing commit suffix", "tag", tag)

		return "", fmt.Errorf("release tag %q: %w", tag, errInvalidReleaseTag)
	}

	return tag[index+1:], nil
}

// Resolve fetches the release checksum manifest and returns archive entries.
//
// Resolve downloads ChecksumsAsset from baseURL for version and verifies that
// both daemon and stack archives exist for every architecture returned by
// Architectures. It does not download the archives themselves.
//
// Example:
//
//	archs, err := release.Resolve(ctx, client, release.DefaultBaseURL, tag)
//	if err != nil {
//		return err
//	}
//	fmt.Println(archs[release.ArchitectureAMD64].Mwan.URL)
func Resolve(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	version string,
) (map[string]Architecture, error) {
	checksumsURL, err := url.JoinPath(baseURL, url.PathEscape(version), ChecksumsAsset)
	if err != nil {
		slog.ErrorContext(ctx, "build of the checksums URL failed", "base", baseURL, "err", err)

		return nil, fmt.Errorf("build the URL of %s: %w", ChecksumsAsset, err)
	}

	checksums, err := fetchChecksums(ctx, client, checksumsURL)
	if err != nil {
		return nil, err
	}

	result := make(map[string]Architecture, len(Architectures()))
	for _, architecture := range Architectures() {
		mwan, err := resolveAsset(
			baseURL,
			version,
			fmt.Sprintf(MwanAssetPattern, architecture),
			checksums,
		)
		if err != nil {
			return nil, err
		}

		stack, err := resolveAsset(
			baseURL,
			version,
			fmt.Sprintf(StackAssetPattern, architecture),
			checksums,
		)
		if err != nil {
			return nil, err
		}

		result[architecture] = Architecture{Mwan: mwan, Stack: stack}
	}

	return result, nil
}

func resolveAsset(
	baseURL string,
	version string,
	name string,
	checksums map[string]string,
) (Asset, error) {
	hash, found := checksums[name]
	if !found {
		return Asset{}, fmt.Errorf(
			"%s of release %s for %s: %w",
			ChecksumsAsset,
			version,
			name,
			errMissingChecksumEntry,
		)
	}

	assetURL, err := url.JoinPath(baseURL, url.PathEscape(version), url.PathEscape(name))
	if err != nil {
		slog.Error("build of the asset URL failed", "base", baseURL, "asset", name, "err", err)

		return Asset{}, fmt.Errorf("build the URL of %s: %w", name, err)
	}

	return Asset{URL: assetURL, SHA256: hash}, nil
}

func fetchChecksums(
	ctx context.Context,
	client *http.Client,
	checksumsURL string,
) (map[string]string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"build of the checksums request failed",
			"url",
			checksumsURL,
			"err",
			err,
		)

		return nil, fmt.Errorf("build the request for %s: %w", checksumsURL, err)
	}

	response, err := client.Do(request)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"download of the release checksums failed",
			"url",
			checksumsURL,
			"err",
			err,
		)

		return nil, fmt.Errorf("download %s: %w", checksumsURL, err)
	}

	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"download %s (HTTP %d): %w",
			checksumsURL,
			response.StatusCode,
			errUnexpectedHTTPStatus,
		)
	}

	return parseChecksums(io.LimitReader(response.Body, maxChecksumsSize))
}

// sha256sum prefixes binary-mode filenames with an asterisk.
func parseChecksums(reader io.Reader) (map[string]string, error) {
	checksums := make(map[string]string)

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != checksumFields {
			return nil, fmt.Errorf("checksum line %q: %w", line, errMalformedChecksumLine)
		}

		hash := strings.ToLower(fields[0])
		if len(hash) != sha256HexLength || strings.Trim(hash, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("checksum line %q: %w", line, errInvalidSHA256Hash)
		}

		checksums[strings.TrimPrefix(fields[1], "*")] = hash
	}

	if err := scanner.Err(); err != nil {
		slog.Error("read of the checksums failed", "err", err)

		return nil, fmt.Errorf("read the checksums: %w", err)
	}

	return checksums, nil
}
