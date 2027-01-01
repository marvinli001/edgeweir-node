// edgeweir-scrub scans a stopped, private restore tree for known retired
// values. Replacements come from a separately regenerated clean tree.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func main() {
	root := flag.String("root", "", "offline restore directory")
	clean := flag.String("clean", "", "replacement tree, dry run unless -apply")
	apply := flag.Bool("apply", false, "replace matched files atomically on the offline copy")
	flag.Parse()
	if *root == "" || *apply && *clean == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	os.Exit(run(*root, *clean, *apply, os.Stdin, os.Stdout))
}

func run(root, clean string, apply bool, input io.Reader, out io.Writer) int {
	var values []string
	data, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &values) != nil || len(values) == 0 {
		fmt.Fprintln(out, "invalid retired-value inventory on stdin")
		return 2
	}
	var patterns [][]byte
	for _, value := range values {
		if len(value) == 0 || len(value) > 8192 {
			return 2
		}
		raw := []byte(value)
		quoted, _ := json.Marshal(value)
		patterns = append(patterns, raw, quoted[1:len(quoted)-1],
			[]byte(base64.StdEncoding.EncodeToString(raw)), []byte(base64.RawURLEncoding.EncodeToString(raw)))
	}
	var replacements *os.Root
	if clean != "" {
		var err error
		replacements, err = os.OpenRoot(clean)
		if err != nil {
			return 2
		}
		defer replacements.Close()
	}
	matched, replaced, unresolved, checked := 0, 0, 0, 0
	err = filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil || !e.IsDir() && !e.Type().IsRegular() {
			return errors.New("unreadable or nonregular entry")
		}
		if e.IsDir() {
			return nil
		}
		checked++
		found, err := scanFile(path, patterns)
		if err != nil || !found {
			return err
		}
		matched++
		fmt.Fprintf(out, "match ordinal=%d\n", checked)
		if replacements == nil {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		st, err := replacements.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
			unresolved++
			return nil
		}
		data, err := replacements.ReadFile(name)
		if err != nil || contains(data, patterns) || !validReplacement(e.Name(), data) {
			unresolved++
			return nil
		}
		if !apply {
			return nil
		}
		if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
			return err
		}
		if found, err := scanFile(path, patterns); found || err != nil {
			return errors.New("post-write verification failed")
		}
		replaced++
		return nil
	})
	fmt.Fprintf(out, "checked=%d matched=%d replaced=%d unresolved=%d complete=%t\n",
		checked, matched, replaced, unresolved, err == nil && checked > 0)
	if err != nil || checked == 0 || unresolved != 0 {
		return 2
	}
	if matched > replaced {
		return 1
	}
	return 0
}

func validReplacement(name string, data []byte) bool {
	if filepath.Ext(name) != ".binpb" {
		return true
	}
	var cfg nodev1.NodeConfig
	return proto.Unmarshal(data, &cfg) == nil && configir.VerifyHash(&cfg) == nil
}

func contains(data []byte, patterns [][]byte) bool {
	for _, p := range patterns {
		if bytes.Contains(data, p) {
			return true
		}
	}
	return false
}

func scanFile(path string, patterns [][]byte) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	overlap := 0
	for _, p := range patterns {
		overlap = max(overlap, len(p)-1)
	}
	buf := make([]byte, (256<<10)+overlap)
	start := 0
	for {
		n, err := f.Read(buf[start:])
		part := buf[:start+n]
		if contains(part, patterns) {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		start = copy(buf, part[max(0, len(part)-overlap):])
	}
}
