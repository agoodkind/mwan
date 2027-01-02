package udev_test

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/udev"
)

type memInfo struct {
	name  string
	isDir bool
	size  int64
}

func (m memInfo) Name() string       { return m.name }
func (m memInfo) Size() int64        { return m.size }
func (m memInfo) ModTime() time.Time { return time.Time{} }
func (m memInfo) IsDir() bool        { return m.isDir }
func (m memInfo) Sys() any           { return nil }
func (m memInfo) Mode() fs.FileMode {
	if m.isDir {
		return fs.ModeDir | 0o755
	}

	return 0o644
}

type memDirEntry struct {
	info memInfo
}

func (e memDirEntry) Name() string               { return e.info.name }
func (e memDirEntry) IsDir() bool                { return e.info.isDir }
func (e memDirEntry) Type() fs.FileMode          { return e.info.Mode().Type() }
func (e memDirEntry) Info() (fs.FileInfo, error) { return e.info, nil }

type memFS struct {
	dirs  map[string]bool
	files map[string][]byte
}

func newMemFS(dirs ...string) *memFS {
	m := &memFS{
		dirs:  make(map[string]bool),
		files: make(map[string][]byte),
	}
	for _, d := range dirs {
		m.dirs[path.Clean(d)] = true
	}

	return m
}

func (m *memFS) ReadDir(directory string) ([]fs.DirEntry, error) {
	clean := path.Clean(directory)
	if !m.dirs[clean] {
		return nil, fs.ErrNotExist
	}

	entries := make([]fs.DirEntry, 0)

	for filePath, data := range m.files {
		if path.Dir(filePath) != clean {
			continue
		}

		entries = append(
			entries,
			memDirEntry{
				info: memInfo{
					name:  path.Base(filePath),
					isDir: false,
					size:  int64(len(data)),
				},
			},
		)
	}

	sort.Slice(
		entries,
		func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		},
	)

	return entries, nil
}

func (m *memFS) ReadFile(filePath string) ([]byte, error) {
	data, ok := m.files[path.Clean(filePath)]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return append([]byte(nil), data...), nil
}

func (m *memFS) Stat(filePath string) (fs.FileInfo, error) {
	clean := path.Clean(filePath)
	if m.dirs[clean] {
		return memInfo{name: path.Base(clean), isDir: true}, nil
	}

	data, ok := m.files[clean]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return memInfo{
		name:  path.Base(clean),
		isDir: false,
		size:  int64(len(data)),
	}, nil
}

func (m *memFS) Remove(filePath string) error {
	clean := path.Clean(filePath)
	if _, ok := m.files[clean]; !ok {
		return fs.ErrNotExist
	}

	delete(m.files, clean)

	return nil
}

func (m *memFS) WriteFile(
	filePath string,
	content []byte,
	_ fs.FileMode,
) (bool, error) {
	clean := path.Clean(filePath)
	if existing, ok := m.files[clean]; ok && bytes.Equal(existing, content) {
		return false, nil
	}

	m.dirs[path.Dir(clean)] = true
	m.files[clean] = append([]byte(nil), content...)

	return true, nil
}

func TestWriteDirManagesOnlyOwnedPhysicalNames(t *testing.T) {
	t.Parallel()

	directory := "/etc/systemd/network"
	fsys := newMemFS(directory)
	connection := interfaceintent.Connection{
		Name:  "enowned0",
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind: interfaceintent.KindPhysical,
			Match: interfaceintent.Match{
				HardwareAddress: "02:00:5e:00:53:77",
			},
		},
	}

	changed, err := udev.WriteDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	)
	if err != nil {
		t.Fatalf("WriteDir: %v", err)
	}

	if len(changed) != 1 {
		t.Fatalf("changed files = %v, want one", changed)
	}

	filePath := path.Join(directory, changed[0])
	content, err := fsys.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read generated file: %v", err)
	}

	if !strings.Contains(
		string(content),
		"PermanentMACAddress=02:00:5e:00:53:77\n",
	) || !strings.Contains(string(content), "NamePolicy=\nName=enowned0\n") {
		t.Fatalf("generated link naming = %q", content)
	}

	changed, err = udev.WriteDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	)
	if err != nil || len(changed) != 0 {
		t.Fatalf("unchanged WriteDir = %v, %v", changed, err)
	}

	connection.Name = "enowned1"
	changed, err = udev.WriteDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	)
	if err != nil || len(changed) != 1 || changed[0] != path.Base(filePath) {
		t.Fatalf("renamed WriteDir = %v, %v", changed, err)
	}

	fsys.files[filePath] = []byte("[Match]\nMACAddress=*\n")
	if _, err := udev.WriteDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	); err == nil || !strings.Contains(err.Error(), "not managed by mwan") {
		t.Fatalf("foreign file error = %v", err)
	}

	delete(fsys.files, filePath)
	if _, err := udev.WriteDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	); err != nil {
		t.Fatalf("restore generated file: %v", err)
	}

	changed, err = udev.WriteDir(fsys, directory, nil)
	if err != nil || len(changed) != 1 {
		t.Fatalf("prune owned file = %v, %v", changed, err)
	}

	if _, err := fsys.Stat(filePath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("owned file after prune: %v", err)
	}

	foreignPath := path.Join(directory, "05-foreign.link")
	fsys.files[foreignPath] = []byte("[Match]\nDriver=virtio_net\n[Link]\nName=foreign0\n")

	if err := udev.ValidateDir(
		fsys,
		directory,
		[]interfaceintent.Connection{connection},
	); err == nil || !strings.Contains(err.Error(), "may match the same device") {
		t.Fatalf("competing link name error = %v", err)
	}
}
