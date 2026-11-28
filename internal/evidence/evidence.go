// Package evidence builds bounded deterministic review context from a source snapshot.
package evidence

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ojiry/vemi/internal/source"
)

const (
	minBudget     = 2048
	maxBudget     = 128 * 1024
	defaultBudget = 24 * 1024
	maxLCSCells   = 250000
	fullFileLines = 80
	contextLines  = 8
)

type Excerpt struct {
	Start int    `json:"start"`
	Text  string `json:"text"`
}

type File struct {
	ID     int       `json:"id"`
	Path   string    `json:"path"`
	Before []Excerpt `json:"before"`
	Head   []Excerpt `json:"head"`
}

type Related struct {
	Path    string  `json:"path"`
	Excerpt Excerpt `json:"excerpt"`
}

type Packet struct {
	Files         []File    `json:"files"`
	Related       []Related `json:"related,omitempty"`
	Complete      bool      `json:"complete"`
	SourceBytes   int       `json:"-"`
	SelectedBytes int       `json:"-"`
}

type fileCandidate struct {
	file             File
	beforeExpansions []Excerpt
	headExpansions   []Excerpt
	beforeChanges    []Excerpt
	headChanges      []Excerpt
	partial          bool
}

type lineRange struct{ start, end int }
type changeGroup struct{ beforeStart, beforeEnd, headStart, headEnd int }
type relatedCandidate struct {
	path    string
	excerpt Excerpt
}

// Build selects deterministic changed-line context and related Go declarations under budget.
func Build(s source.Snapshot, budget int) (Packet, error) {
	if err := s.Validate(); err != nil {
		return Packet{}, errors.New("invalid source snapshot")
	}
	if budget == 0 {
		budget = defaultBudget
	} else if budget < minBudget || budget > maxBudget {
		return Packet{}, errors.New("evidence budget outside limits")
	}
	p := Packet{Files: []File{}, Complete: true}
	for _, content := range s.Head {
		p.SourceBytes += len(content)
	}
	for _, content := range s.Before {
		p.SourceBytes += len(content)
	}

	candidates := make([]fileCandidate, 0, len(s.Changes))
	unchanged := false
	for _, change := range s.Changes {
		before, hasBefore := s.Before[change.Path]
		head, hasHead := s.Head[change.Path]
		if hasBefore && hasHead && before == head {
			unchanged = true
			continue
		}
		bc, hc, beforeChanges, headChanges, partial := makeDiffExcerpts(before, hasBefore, head, hasHead)
		candidate := fileCandidate{file: File{ID: change.ID, Path: change.Path, Before: bc, Head: hc}, beforeChanges: beforeChanges, headChanges: headChanges, partial: partial}
		if strings.EqualFold(filepath.Ext(change.Path), ".go") {
			candidate.beforeExpansions, candidate.headExpansions = changedGoExpansions(change.Path, before, hasBefore, head, hasHead, beforeChanges, headChanges)
		}
		candidates = append(candidates, candidate)
	}

	// Changed files are indivisible units: never serialize a prefix of a file's evidence.
	p.Complete = false // Reserve the longer JSON representation while fitting.
	omitted := unchanged
	for _, candidate := range candidates {
		trial := p
		trial.Files = append(append([]File(nil), p.Files...), candidate.file)
		if packetSize(trial) > budget {
			omitted = true
			continue
		}
		p.Files = append(p.Files, candidate.file)
		if candidate.partial {
			omitted = true
		}
	}

	// Function and type declarations are optional expansions of already selected files.
	for _, candidate := range candidates {
		idx := indexID(p.Files, candidate.file.ID)
		if idx < 0 {
			continue
		}
		for _, excerpt := range candidate.headExpansions {
			idx = indexID(p.Files, candidate.file.ID)
			if idx < 0 || excerptCovered(p.Files[idx].Head, excerpt) {
				continue
			}
			trial := p
			trial.Files = append([]File(nil), p.Files...)
			trial.Files[idx].Head = append(append([]Excerpt(nil), p.Files[idx].Head...), excerpt)
			trial.Files[idx].Head = mergeExcerpts(trial.Files[idx].Head, s.Head[candidate.file.Path])
			if packetSize(trial) <= budget {
				p = trial
			}
		}
		for _, excerpt := range candidate.beforeExpansions {
			idx = indexID(p.Files, candidate.file.ID)
			if idx < 0 || excerptCovered(p.Files[idx].Before, excerpt) {
				continue
			}
			trial := p
			trial.Files = append([]File(nil), p.Files...)
			trial.Files[idx].Before = append(append([]Excerpt(nil), p.Files[idx].Before...), excerpt)
			trial.Files[idx].Before = mergeExcerpts(trial.Files[idx].Before, s.Before[candidate.file.Path])
			if packetSize(trial) <= budget {
				p = trial
			}
		}
	}
	related := relatedGoSnippets(s, candidates)
	for i, item := range related {
		if i >= 3 {
			break
		}
		trial := p
		trial.Related = append(append([]Related(nil), p.Related...), Related{Path: item.path, Excerpt: item.excerpt})
		if packetSize(trial) > budget {
			omitted = true
			continue
		}
		p.Related = append(p.Related, Related{Path: item.path, Excerpt: item.excerpt})
	}
	if len(related) > 3 {
		omitted = true
	}
	// Related context is helpful but optional; changed evidence omissions and conservative diff fallback are incomplete.
	if omitted {
		p.Complete = false
	} else {
		p.Complete = true
	}
	p.SelectedBytes = packetSize(p)
	if p.SelectedBytes > budget {
		// Complete=false is one byte longer than true; remove complete file chunks until the packet fits.
		p.Complete = false
		for len(p.Files) > 0 && packetSize(p) > budget {
			p.Files = p.Files[:len(p.Files)-1]
		}
		p.SelectedBytes = packetSize(p)
	}
	return p, nil
}

// ContainsHeadLine reports whether an exact changed file ID and head line are represented.
func (p Packet) ContainsHeadLine(id, line int) bool {
	if id < 1 || line < 1 {
		return false
	}
	for _, file := range p.Files {
		if file.ID != id {
			continue
		}
		for _, excerpt := range file.Head {
			count := lineCount(excerpt.Text)
			if count > 0 && line >= excerpt.Start && line < excerpt.Start+count {
				return true
			}
		}
		return false
	}
	return false
}

func packetSize(p Packet) int { b, _ := json.Marshal(p); return len(b) }

func makeDiffExcerpts(before string, hasBefore bool, head string, hasHead bool) ([]Excerpt, []Excerpt, []Excerpt, []Excerpt, bool) {
	oldLines, newLines := splitLines(before), splitLines(head)
	if !hasBefore {
		oldLines = nil
	}
	if !hasHead {
		newLines = nil
	}
	groups, exact := diffGroups(oldLines, newLines)
	if !exact {
		groups, exact = fallbackGroups(oldLines, newLines)
	}
	beforeChanges := excerptsForChanges(oldLines, groups, true)
	headChanges := excerptsForChanges(newLines, groups, false)
	if len(oldLines) <= fullFileLines && len(newLines) <= fullFileLines {
		return fullExcerpt(oldLines), fullExcerpt(newLines), beforeChanges, headChanges, false
	}
	oldRanges, newRanges := groupedRanges(groups, len(oldLines), len(newLines))
	return excerptsForRanges(oldLines, oldRanges), excerptsForRanges(newLines, newRanges), beforeChanges, headChanges, !exact
}

func excerptsForChanges(lines []string, groups []changeGroup, oldSide bool) []Excerpt {
	ranges := make([]lineRange, 0, len(groups))
	for _, g := range groups {
		start, end := g.headStart, g.headEnd
		if oldSide {
			start, end = g.beforeStart, g.beforeEnd
		}
		if start == end && len(lines) > 0 {
			if start > 0 {
				start--
			} else {
				end++
			}
		}
		if start < 0 {
			start = 0
		}
		if end > len(lines) {
			end = len(lines)
		}
		if end > start {
			ranges = append(ranges, lineRange{start, end})
		}
	}
	return excerptsForRanges(lines, mergeRanges(ranges))
}

func mergeRanges(ranges []lineRange) []lineRange {
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start == ranges[j].start {
			return ranges[i].end < ranges[j].end
		}
		return ranges[i].start < ranges[j].start
	})
	out := make([]lineRange, 0, len(ranges))
	for _, r := range ranges {
		if len(out) > 0 && r.start <= out[len(out)-1].end {
			if r.end > out[len(out)-1].end {
				out[len(out)-1].end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func fullExcerpt(lines []string) []Excerpt {
	if len(lines) == 0 {
		return []Excerpt{}
	}
	return []Excerpt{{Start: 1, Text: strings.Join(lines, "")}}
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.SplitAfter(text, "\n")
	if strings.HasSuffix(text, "\n") {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func lineCount(text string) int {
	if text == "" {
		return 0
	}
	return len(splitLines(text))
}

func diffGroups(oldLines, newLines []string) ([]changeGroup, bool) {
	n, m := len(oldLines), len(newLines)
	if (n+1) > 0 && (m+1) > maxLCSCells/(n+1) {
		return nil, false
	}
	cols := m + 1
	dp := make([]uint32, (n+1)*cols)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			at := i*cols + j
			if oldLines[i] == newLines[j] {
				dp[at] = dp[(i+1)*cols+j+1] + 1
			} else if dp[(i+1)*cols+j] >= dp[i*cols+j+1] {
				dp[at] = dp[(i+1)*cols+j]
			} else {
				dp[at] = dp[i*cols+j+1]
			}
		}
	}
	groups := make([]changeGroup, 0)
	i, j := 0, 0
	for i < n || j < m {
		if i < n && j < m && oldLines[i] == newLines[j] {
			i++
			j++
			continue
		}
		g := changeGroup{beforeStart: i, headStart: j}
		for i < n || j < m {
			if i < n && j < m && oldLines[i] == newLines[j] {
				break
			}
			if i < n && (j == m || dp[(i+1)*cols+j] >= dp[i*cols+j+1]) {
				i++
			} else {
				j++
			}
		}
		g.beforeEnd, g.headEnd = i, j
		groups = append(groups, g)
	}
	return groups, true
}

func fallbackGroups(oldLines, newLines []string) ([]changeGroup, bool) {
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix && oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}
	oldEnd, newEnd := len(oldLines)-suffix, len(newLines)-suffix
	if oldEnd-prefix <= 48 && newEnd-prefix <= 48 {
		return []changeGroup{{prefix, oldEnd, prefix, newEnd}}, true
	}
	// Keep both boundaries of a large replacement; Complete=false records omitted interior evidence.
	firstOldEnd, firstNewEnd := minInt(prefix+8, oldEnd), minInt(prefix+8, newEnd)
	groups := []changeGroup{{prefix, firstOldEnd, prefix, firstNewEnd}}
	lastOldStart, lastNewStart := maxInt(prefix, oldEnd-8), maxInt(prefix, newEnd-8)
	if lastOldStart > firstOldEnd || lastNewStart > firstNewEnd {
		groups = append(groups, changeGroup{lastOldStart, oldEnd, lastNewStart, newEnd})
	}
	return groups, false
}

func groupedRanges(groups []changeGroup, oldN, newN int) ([]lineRange, []lineRange) {
	oldRanges, newRanges := make([]lineRange, 0), make([]lineRange, 0)
	for _, g := range groups {
		a := lineRange{maxInt(0, g.beforeStart-contextLines), minInt(oldN, g.beforeEnd+contextLines)}
		b := lineRange{maxInt(0, g.headStart-contextLines), minInt(newN, g.headEnd+contextLines)}
		if len(oldRanges) > 0 && a.start <= oldRanges[len(oldRanges)-1].end && b.start <= newRanges[len(newRanges)-1].end {
			oldRanges[len(oldRanges)-1].end = maxInt(oldRanges[len(oldRanges)-1].end, a.end)
			newRanges[len(newRanges)-1].end = maxInt(newRanges[len(newRanges)-1].end, b.end)
		} else {
			oldRanges = append(oldRanges, a)
			newRanges = append(newRanges, b)
		}
	}
	return oldRanges, newRanges
}

func excerptsForRanges(lines []string, ranges []lineRange) []Excerpt {
	out := make([]Excerpt, 0, len(ranges))
	for _, r := range ranges {
		if r.end <= r.start {
			continue
		}
		out = append(out, Excerpt{Start: r.start + 1, Text: strings.Join(lines[r.start:r.end], "")})
	}
	return out
}

func changedGoExpansions(path, before string, hasBefore bool, head string, hasHead bool, beforeChanges, headChanges []Excerpt) ([]Excerpt, []Excerpt) {
	var beforeExpanded, headExpanded []Excerpt
	if hasHead {
		headExpanded = declarationsForChanged(path, head, headChanges)
	}
	if hasBefore {
		beforeExpanded = declarationsForChanged(path, before, beforeChanges)
	}
	return dedupeExcerpts(beforeExpanded), dedupeExcerpts(headExpanded)
}

func declarationsForChanged(path, text string, changed []Excerpt) []Excerpt {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, path, text, parser.ParseComments)
	if err != nil {
		return nil
	}
	lines := splitLines(text)
	out := make([]Excerpt, 0)
	add := func(node ast.Node, doc *ast.CommentGroup) {
		start := fset.Position(node.Pos()).Line
		if doc != nil {
			start = fset.Position(doc.Pos()).Line
		}
		end := fset.Position(node.End()).Line
		if end-start > 200 {
			return
		}
		if !lineRangesOverlap(changed, start, end) {
			return
		}
		if start < 1 || end > len(lines) || end < start {
			return
		}
		text := strings.Join(lines[start-1:end], "")
		if len(text) <= 8192 {
			out = append(out, Excerpt{Start: start, Text: text})
		}
	}
	for _, decl := range parsed.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			add(d, d.Doc)
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				comment := ts.Doc
				if comment == nil {
					comment = d.Doc
				}
				add(ts, comment)
			}
		}
	}
	return out
}

func lineRangesOverlap(excerpts []Excerpt, start, end int) bool {
	for _, e := range excerpts {
		if e.Start <= end && e.Start+lineCount(e.Text)-1 >= start {
			return true
		}
	}
	return false
}

func excerptCovered(excerpts []Excerpt, target Excerpt) bool {
	for _, e := range excerpts {
		if target.Start >= e.Start && target.Start+lineCount(target.Text) <= e.Start+lineCount(e.Text) {
			return true
		}
	}
	return false
}

func dedupeExcerpts(excerpts []Excerpt) []Excerpt {
	seen := map[string]bool{}
	out := make([]Excerpt, 0, len(excerpts))
	for _, e := range excerpts {
		key := strconv.Itoa(e.Start) + "\x00" + e.Text
		if !seen[key] {
			seen[key] = true
			out = append(out, e)
		}
	}
	sortExcerpts(out)
	return out
}

func mergeExcerpts(excerpts []Excerpt, sourceText string) []Excerpt {
	lines := splitLines(sourceText)
	ranges := make([]lineRange, 0, len(excerpts))
	for _, excerpt := range excerpts {
		if excerpt.Start < 1 {
			continue
		}
		start := excerpt.Start - 1
		end := start + lineCount(excerpt.Text)
		if end > len(lines) {
			end = len(lines)
		}
		if end <= start {
			continue
		}
		ranges = append(ranges, lineRange{start, end})
	}
	merged := mergeRanges(ranges)
	out := make([]Excerpt, 0, len(merged))
	for _, r := range merged {
		out = append(out, Excerpt{Start: r.start + 1, Text: strings.Join(lines[r.start:r.end], "")})
	}
	return out
}

func sortExcerpts(excerpts []Excerpt) {
	sort.Slice(excerpts, func(i, j int) bool {
		if excerpts[i].Start == excerpts[j].Start {
			return excerpts[i].Text < excerpts[j].Text
		}
		return excerpts[i].Start < excerpts[j].Start
	})
}

func relatedGoSnippets(s source.Snapshot, changed []fileCandidate) []relatedCandidate {
	refsByDirPkg := map[string]map[string]bool{}
	changedPaths := map[string]bool{}
	for _, c := range changed {
		changedPaths[c.file.Path] = true
	}
	for _, c := range changed {
		if !strings.EqualFold(filepath.Ext(c.file.Path), ".go") {
			continue
		}
		body := s.Head[c.file.Path]
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, c.file.Path, body, parser.ParseComments)
		if err != nil {
			continue
		}
		refs := refsByDirPkg[pathpkg.Dir(c.file.Path)+"\x00"+parsed.Name.Name]
		if refs == nil {
			refs = map[string]bool{}
			refsByDirPkg[pathpkg.Dir(c.file.Path)+"\x00"+parsed.Name.Name] = refs
		}
		for _, decl := range parsed.Decls {
			if !nodeOverlaps(decl, fset, c.headChanges) {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					refs[id.Name] = true
				}
				return true
			})
		}
	}
	paths := make([]string, 0, len(s.Head))
	for path := range s.Head {
		if strings.EqualFold(filepath.Ext(path), ".go") {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	out := make([]relatedCandidate, 0)
	for _, path := range paths {
		if changedPaths[path] {
			continue
		}
		body := s.Head[path]
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, body, parser.ParseComments)
		if err != nil {
			continue
		}
		refs := refsByDirPkg[pathpkg.Dir(path)+"\x00"+parsed.Name.Name]
		if len(refs) == 0 {
			continue
		}
		lines := splitLines(body)
		add := func(name string, node ast.Node, doc *ast.CommentGroup) {
			if !refs[name] {
				return
			}
			start := fset.Position(node.Pos()).Line
			if doc != nil {
				start = fset.Position(doc.Pos()).Line
			}
			end := fset.Position(node.End()).Line
			if end-start > 120 || start < 1 || end > len(lines) || end < start {
				return
			}
			text := strings.Join(lines[start-1:end], "")
			if len(text) > 4096 {
				return
			}
			out = append(out, relatedCandidate{path: path, excerpt: Excerpt{Start: start, Text: text}})
		}
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					add(d.Name.Name, d, d.Doc)
				}
			case *ast.GenDecl:
				if d.Tok == token.TYPE {
					for _, spec := range d.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok {
							doc := ts.Doc
							if doc == nil {
								doc = d.Doc
							}
							add(ts.Name.Name, ts, doc)
						}
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].path == out[j].path {
			if out[i].excerpt.Start == out[j].excerpt.Start {
				return out[i].excerpt.Text < out[j].excerpt.Text
			}
			return out[i].excerpt.Start < out[j].excerpt.Start
		}
		return out[i].path < out[j].path
	})
	merged := make([]relatedCandidate, 0, len(out))
	for i := 0; i < len(out); {
		pathName := out[i].path
		var excerpts []Excerpt
		j := i
		for j < len(out) && out[j].path == pathName {
			excerpts = append(excerpts, out[j].excerpt)
			j++
		}
		for _, excerpt := range mergeExcerpts(excerpts, s.Head[pathName]) {
			merged = append(merged, relatedCandidate{path: pathName, excerpt: excerpt})
		}
		i = j
	}
	return merged
}

func nodeOverlaps(node ast.Node, fset *token.FileSet, excerpts []Excerpt) bool {
	return lineRangesOverlap(excerpts, fset.Position(node.Pos()).Line, fset.Position(node.End()).Line)
}
func containsID(files []File, id int) bool { return indexID(files, id) >= 0 }
func indexID(files []File, id int) int {
	for i := range files {
		if files[i].ID == id {
			return i
		}
	}
	return -1
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
