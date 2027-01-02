package check

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// A tracked file past this size is almost always a built artefact or a data
// dump that does not belong in git. Applies to public and private repos.
const largeFileLimit = 10 << 20

var lfsPointerPrefix = []byte("version https://git-lfs.github.com/spec/v1")

// checkLargeFiles flags tracked regular files over 10 MiB outside testdata/
// except for vendored text and Git LFS pointer stubs.
func checkLargeFiles(root string, files []string) ([]Finding, error) {
	var out []Finding
	for _, f := range files {
		if hasSegment(f, "testdata") {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(f))
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() <= largeFileLimit {
			continue
		}
		vendored := isVendored(f)
		exempt, err := exemptLargeFile(p, vendored)
		// A vendored finding requires a positive binary probe. Elsewhere
		// keep reporting large files unless we recognise an LFS pointer.
		if err != nil && vendored {
			return nil, fmt.Errorf("probe %s: %w", f, err)
		}
		if exempt {
			continue
		}
		out = append(out, Finding{Check: LargeFile, Path: f,
			Msg: fmt.Sprintf("tracked file is %.1f MiB, above the %d MiB limit",
				float64(st.Size())/(1<<20), largeFileLimit>>20)})
	}
	return out, nil
}

func exemptLargeFile(p string, vendored bool) (bool, error) {
	fh, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer fh.Close()
	// Use the same NUL probe as scanFile for third-party sources. Elsewhere
	// only the LFS prefix matters, even for a file that looks like text.
	size := len(lfsPointerPrefix)
	if vendored {
		size = binaryProbe
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(fh, buf); err != nil {
		return false, err
	}
	return bytes.HasPrefix(buf, lfsPointerPrefix) || (vendored && bytes.IndexByte(buf, 0) < 0), nil
}
