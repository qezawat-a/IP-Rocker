package cfranges

import (
	"os"
	"path/filepath"
)

// DefaultIPsFile is the list file IP-ROCKER looks for when none is named.
const DefaultIPsFile = "ips.txt"

// FindIPsFile returns the first ips.txt found in the current directory, then
// next to the running binary, so `./iprocker` run from the project folder
// picks up the list kept there. It returns "" when there is none.
func FindIPsFile() string {
	var dirs []string
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		dirs = append(dirs, filepath.Dir(exe))
	}
	for _, d := range dirs {
		p := filepath.Join(d, DefaultIPsFile)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// LoadIPsFile reads a list file leniently (see ParseCustomListLenient). A
// leading "~/" is expanded to the home directory.
func LoadIPsFile(path string) (ParseResult, error) {
	if len(path) >= 2 && path[:2] == "~/" {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ParseResult{}, err
	}
	return ParseCustomListLenient(string(data)), nil
}
