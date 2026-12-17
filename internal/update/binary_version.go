package update

import (
	"debug/buildinfo"
	"fmt"
	"runtime/debug"
	"strings"
)

// BuildVersion returns the main.version the release build set with -X, or
// "" when the binary carries none. Release builds must not use -trimpath,
// which drops -ldflags from the build information.
func BuildVersion(info *debug.BuildInfo) string {
	for _, s := range info.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		return linkerVersion(s.Value)
	}
	return ""
}

func linkerVersion(flags string) string {
	fields, ok := splitLinkerFlags(flags)
	if !ok {
		return ""
	}
	version := ""
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if !strings.HasPrefix(f, "-") || f == "--" {
			break // flag parsing ends at the first positional argument
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(f, "-"), "-"), "=")
		if !hasValue {
			switch name {
			// Boolean linker flags do not consume the next argument.
			case "8", "a", "aslr", "asan", "bindnow", "c", "checklinkname", "compressdwarf",
				"d", "debugnosplit", "dumpdep", "e", "f", "g", "h", "linkshared", "msan",
				"n", "pruneweakmap", "race", "s", "v", "w":
				continue
			}
			// Other linker flags take values. Consume those too, so an
			// external linker argument cannot masquerade as our -X flag.
			i++
			if i == len(fields) {
				return ""
			}
			value = fields[i]
		}
		if name == "X" {
			if v, found := strings.CutPrefix(value, "main.version="); found {
				version = v // cmd/link uses the last assignment to a symbol
			}
		}
	}
	return version
}

// splitLinkerFlags follows Go's -ldflags quoting: quotes only at the start
// of a field, with no escape processing inside them. Malformed input fails
// closed instead of trusting a version from a partial parse.
func splitLinkerFlags(flags string) ([]string, bool) {
	var fields []string
	for {
		flags = strings.TrimLeft(flags, " \t\r\n")
		if flags == "" {
			return fields, true
		}
		if flags[0] == '\'' || flags[0] == '"' {
			end := strings.IndexByte(flags[1:], flags[0])
			if end < 0 {
				return nil, false
			}
			fields = append(fields, flags[1:end+1])
			flags = flags[end+2:]
			continue
		}
		end := strings.IndexAny(flags, " \t\r\n")
		if end < 0 {
			return append(fields, flags), true
		}
		fields = append(fields, flags[:end])
		flags = flags[end:]
	}
}

// BinaryVersion reads the version from the build information of the
// binary at path without running it; "" when it has none.
func BinaryVersion(path string) string {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return ""
	}
	return BuildVersion(info)
}

// checkBinaryFloor applies CheckNodeFloor to the version the binary at
// path carries. A binary without one is below both floors.
func checkBinaryFloor(path string, enrolled, profiled func() (bool, error)) error {
	version := BinaryVersion(path)
	if err := CheckNodeFloor(version, enrolled, profiled); err != nil {
		return fmt.Errorf("downloaded binary is version %q: %w", version, err)
	}
	return nil
}
