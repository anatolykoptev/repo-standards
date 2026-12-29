package initfiles

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/anatolykoptev/repo-standards/internal/check"
)

var headingRE = regexp.MustCompile(`^#{1,6}[ \t]+(.+?)\s*$`)

const indexFile = "docs/INDEX.md"
const indexTableHead = "| Document | Description |\n|---|---|\n"

// indexMarkdown renders docs/INDEX.md: one table row per required index
// target, linked by the path relative to docs/ that the index check resolves.
// files is the repository file set (tracked files plus the ones this run
// created); written holds content this run produced, so a dry run renders the
// same index a real run would.
func indexMarkdown(root string, files []string, written map[string][]byte) string {
	var b strings.Builder
	b.WriteString("# Documentation index\n\n" + indexTableHead)
	for _, t := range check.IndexTargets(files) {
		desc := firstHeading(root, t.Path, written)
		if desc == "" {
			desc = t.Path
		}
		b.WriteString(indexRow(t, desc))
	}
	return b.String()
}

// indexRow renders one index table row: "[label](target) | description".
func indexRow(t check.IndexTarget, desc string) string {
	return fmt.Sprintf("| [%s](%s) | %s |\n", linkText(label(t.Path)), linkTarget(relFromDocs(t.Path)), cell(desc))
}

// IndexOptions configures UpdateIndex.
type IndexOptions struct {
	Root   string
	DryRun bool // report what would be appended, write nothing
}

// IndexResult is what repo-standards index did.
type IndexResult struct {
	// Lines narrate the run: "created docs/INDEX.md", "indexed X" or
	// "would index X", in target order.
	Lines []string
	// NotGit is set when root was not a git work tree.
	NotGit bool
}

// UpdateIndex appends a docs/INDEX.md row for every tracked document the
// index-link rule reports as unindexed; existing rows are never rewritten or
// reordered. When docs/INDEX.md is missing it is generated whole, exactly as
// init generates it.
func UpdateIndex(opts IndexOptions) (res IndexResult, err error) {
	files, notGit, err := check.RepoFiles(opts.Root)
	if err != nil {
		return IndexResult{}, err
	}
	res.NotGit = notGit
	resolvedRoot, err := filepath.EvalSymlinks(opts.Root)
	if err != nil {
		return IndexResult{}, err
	}
	p := filepath.Join(resolvedRoot, "docs", "INDEX.md")
	data, err := os.ReadFile(p)
	if err != nil {
		if !os.IsNotExist(err) {
			return IndexResult{}, err
		}
		// Missing: generate the index whole, like init does.
		if err := checkPath(resolvedRoot, indexFile); err != nil {
			return res, err
		}
		if opts.DryRun {
			res.Lines = append(res.Lines, "would create "+indexFile)
			return res, nil
		}
		created, err := writeNew(resolvedRoot, indexFile, []byte(indexMarkdown(resolvedRoot, files, nil)))
		if err != nil {
			return res, err
		}
		if created {
			res.Lines = append(res.Lines, "created "+indexFile)
		} else {
			res.Lines = append(res.Lines, "kept "+indexFile)
		}
		return res, nil
	}
	md := string(data)
	unindexed := check.UnindexedTargets(md, files)
	if len(unindexed) == 0 {
		res.Lines = append(res.Lines, indexFile+" is complete")
		return res, nil
	}
	if opts.DryRun {
		for _, t := range unindexed {
			res.Lines = append(res.Lines, "would index "+t.Path)
		}
		return res, nil
	}
	if err := checkPath(resolvedRoot, indexFile); err != nil {
		return res, err
	}
	var b strings.Builder
	for _, t := range unindexed {
		desc := firstHeading(resolvedRoot, t.Path, nil)
		if desc == "" {
			desc = t.Path
		}
		b.WriteString(indexRow(t, desc))
	}
	at, rows := indexInsertion(md, b.String())
	fh, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return res, err
	}
	// Leave the prefix in place and move any text following the table
	// along with the insertion. The file always grows.
	if _, err := fh.WriteAt([]byte(rows+md[at:]), int64(at)); err != nil {
		fh.Close()
		return res, err
	}
	if err := fh.Close(); err != nil {
		return res, err
	}
	for _, t := range unindexed {
		res.Lines = append(res.Lines, "indexed "+t.Path)
	}
	return res, nil
}

// indexInsertion formats the new rows with the first line's ending. If the
// file has no final newline, put the separator before the rows instead.
func indexInsertion(md, rows string) (int, string) {
	eol := "\n"
	if first, _, ok := strings.Cut(md, "\n"); ok && strings.HasSuffix(first, "\r") {
		eol = "\r\n"
	}
	at := check.IndexTableEnd(md)
	if at < 0 {
		at = len(md)
		rows = indexTableHead + rows
		if md != "" && !strings.HasSuffix(md, eol+eol) {
			rows = "\n" + rows
		}
	}
	if at > 0 && md[at-1] != '\n' {
		rows = "\n" + strings.TrimSuffix(rows, "\n")
	}
	return at, strings.ReplaceAll(rows, "\n", eol)
}

// label is the link text for a row: the path relative to the repository root,
// without its docs/ prefix or extension.
func label(p string) string {
	s := strings.TrimPrefix(p, "docs/")
	if ext := path.Ext(s); ext != "" {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

// relFromDocs is the link target for p resolved against docs/: a page under
// docs/ loses the prefix, everything else climbs one level.
func relFromDocs(p string) string {
	if rest, ok := strings.CutPrefix(p, "docs/"); ok {
		return rest
	}
	return "../" + p
}

// firstHeading returns the first Markdown heading of a file, from content
// this run wrote or from the work tree.
func firstHeading(root, rel string, written map[string][]byte) string {
	data, ok := written[rel]
	if !ok {
		var err error
		if data, err = os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			return ""
		}
	}
	for _, l := range strings.Split(string(data), "\n") {
		if m := headingRE.FindStringSubmatch(l); m != nil {
			return m[1]
		}
	}
	return ""
}

// linkText escapes a link's visible text: \ before ] or ( would form an
// unintended escape, ] closes the link early, [ opens a nested one, a bare (
// can start a destination inside the text, and | ends the table cell.
func linkText(s string) string {
	return strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "(", "\\(", "|", "\\|").Replace(s)
}

// linkEsc percent-encodes what cannot appear inside an angle-bracket target:
// the delimiters themselves, the characters the link parser splits a
// fragment or query on, and %, which it would otherwise unescape into a
// different name. | is encoded too: inside a table row a bare | ends the
// cell on GitHub even in a link target.
var linkEsc = strings.NewReplacer(
	"%", "%25", "<", "%3C", ">", "%3E", "?", "%3F", "#", "%23", "|", "%7C")

// linkTarget renders a link destination. A bare target is read up to the
// first space or ) — and a leading < already opens an angle-bracket
// destination — so a path carrying a breaking character goes in angle
// brackets.
func linkTarget(t string) string {
	if strings.ContainsAny(t, " \t()<>?#%") {
		return "<" + linkEsc.Replace(t) + ">"
	}
	return linkEsc.Replace(t)
}

// cell escapes a table cell: a bare | would end the column.
func cell(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
