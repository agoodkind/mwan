package networkd

import (
	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
)

// ObsoleteLinkFiles lists generated .link filenames in directory that the
// current configuration would prune, without modifying directory.
//
// Early-boot link setup passes the returned slice to linkboot.ValidateDir so
// retiring networkd-generated .link files do not trigger conflict errors.
//
// Example:
//
//	When enatt0 transitions from networkd to mwan ownership, 20-enatt0.link
//	is returned so linkboot validation allows replacing it.
func ObsoleteLinkFiles(
	directory string,
	connections []interfaceintent.Connection,
	tables map[connectionid.ID]int,
	preserveStatic map[connectionid.ID]bool,
) ([]string, error) {
	rendered, err := renderAll(connections, tables, preserveStatic)
	if err != nil {
		return nil, err
	}

	obsolete, err := obsoleteFiles(directory, rendered)
	if err != nil {
		return nil, err
	}

	var names []string

	for _, file := range obsolete {
		if file.Kind == FileLink {
			names = append(names, file.File)
		}
	}

	return names, nil
}
