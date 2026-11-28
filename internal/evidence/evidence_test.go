package evidence

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ojiry/vemi/internal/source"
)

func snapshot(changes []source.Change, head, before map[string]string) source.Snapshot {
	return source.Snapshot{Changes: changes, Head: head, Before: before}
}

func TestBuildRetainsTinyRegressionAndExactHeadLine(t *testing.T) {
	old := "package calc\n\n// Subtract returns a minus b.\nfunc Subtract(a, b int) int {\n\treturn a - b\n}\n"
	head := strings.Replace(old, "return a - b", "return a + b", 1)
	s := snapshot([]source.Change{{ID: 1, Path: "calc.go", Before: true, Head: true}}, map[string]string{"calc.go": head}, map[string]string{"calc.go": old})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ContainsHeadLine(1, 5) {
		t.Fatal("changed head line 5 was omitted")
	}
	if p.ContainsHeadLine(1, 7) {
		t.Fatal("line outside head content was reported")
	}
	if p.ContainsHeadLine(2, 5) {
		t.Fatal("unknown file id was reported")
	}
	joined := strings.Join(excerptTexts(p.Files[0].Head), "\n")
	if !strings.Contains(joined, "Subtract returns a minus b") || !strings.Contains(joined, "return a + b") {
		t.Fatal("contract or changed line omitted")
	}
	if !p.Complete {
		t.Fatal("small complete change should be marked complete")
	}
}

func TestBuildExcludesUnchangedLargeFiles(t *testing.T) {
	changed := "package p\nfunc F() {\n\treturn\n}\n"
	large := strings.Repeat("This unrelated source must not enter the packet.\n", 4000)
	s := snapshot([]source.Change{{ID: 1, Path: "changed.go", Head: true}}, map[string]string{"changed.go": changed, "unrelated.go": large}, map[string]string{})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(p)
	if strings.Contains(string(data), "unrelated.go") || strings.Contains(string(data), "unrelated source") {
		t.Fatal("unmodified source leaked into review context")
	}
	if len(data) >= len(large)/10 {
		t.Fatal("selected evidence was not substantially smaller than source input")
	}
	t.Logf("synthetic source_bytes=%d context_bytes=%d complete=%t", p.SourceBytes, p.SelectedBytes, p.Complete)
	if p.SourceBytes <= p.SelectedBytes {
		t.Fatal("source and selected byte counters are inconsistent")
	}
}

func TestBuildBudgetIncludesJSONEscapingAndMarksTruncation(t *testing.T) {
	old := strings.Repeat(strings.Repeat("<\"&", 50)+"\n", 2200)
	head := strings.Repeat(strings.Repeat("<\"&", 50)+"!\n", 2200)
	s := snapshot([]source.Change{{ID: 1, Path: "large.txt", Before: true, Head: true}}, map[string]string{"large.txt": head}, map[string]string{"large.txt": old})
	p, err := Build(s, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 2048 || p.SelectedBytes != len(data) {
		t.Fatalf("packet exceeds exact JSON budget: selected=%d actual=%d", p.SelectedBytes, len(data))
	}
	if p.Complete {
		t.Fatal("conservative large-file fallback must mark omissions")
	}
}

func TestBuildOmitsWholeChunkWhenItCannotFit(t *testing.T) {
	old := strings.Repeat(strings.Repeat("o", 180)+"\n", 2000)
	head := strings.Repeat(strings.Repeat("h", 180)+"\n", 2000)
	s := snapshot([]source.Change{{ID: 1, Path: "huge.txt", Before: true, Head: true}}, map[string]string{"huge.txt": head}, map[string]string{"huge.txt": old})
	p, err := Build(s, minBudget)
	if err != nil {
		t.Fatal(err)
	}
	if p.Complete || len(p.Files) != 0 {
		t.Fatal("oversized changed chunk should be omitted as a whole")
	}
	data, _ := json.Marshal(p)
	if len(data) > minBudget {
		t.Fatal("empty incomplete packet exceeds budget")
	}
}

func TestBuildProducesSeparateDeterministicHunks(t *testing.T) {
	var oldLines, newLines []string
	for i := 1; i <= 180; i++ {
		oldLines = append(oldLines, fmt.Sprintf("line %03d\n", i))
		newLines = append(newLines, fmt.Sprintf("line %03d\n", i))
	}
	newLines[9] = "changed first\n"
	newLines[119] = "changed second\n"
	s := snapshot([]source.Change{{ID: 1, Path: "many.txt", Before: true, Head: true}}, map[string]string{"many.txt": strings.Join(newLines, "")}, map[string]string{"many.txt": strings.Join(oldLines, "")})
	first, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("repeated builds differ")
	}
	if len(first.Files[0].Head) != 2 {
		t.Fatalf("got %d hunks, want 2", len(first.Files[0].Head))
	}
	if !first.ContainsHeadLine(1, 10) || !first.ContainsHeadLine(1, 120) || first.ContainsHeadLine(1, 60) {
		t.Fatal("line coverage does not match selected hunks")
	}
}

func TestBuildUsesManifestOrderAndRelatedGoSnippets(t *testing.T) {
	one := "package p\nfunc Changed() { helper() }\n"
	two := "package p\nfunc Other() { helper() }\n"
	helper := "package p\n\n// helper supports changed paths.\nfunc helper() {}\n"
	s := snapshot([]source.Change{
		{ID: 1, Path: "z.go", Head: true},
		{ID: 2, Path: "a.go", Head: true},
	}, map[string]string{"z.go": one, "a.go": two, "helper.go": helper}, map[string]string{})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Files) != 2 || p.Files[0].Path != "z.go" || p.Files[1].Path != "a.go" {
		t.Fatal("files do not follow manifest order")
	}
	if len(p.Related) == 0 || p.Related[0].Path != "helper.go" {
		t.Fatal("related Go helper was not included")
	}
	data1, _ := json.Marshal(p)
	p2, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	data2, _ := json.Marshal(p2)
	if string(data1) != string(data2) {
		t.Fatal("serialized packet order is nondeterministic")
	}
}

func excerptTexts(excerpts []Excerpt) []string {
	out := make([]string, len(excerpts))
	for i, e := range excerpts {
		out[i] = e.Text
	}
	return out
}

func TestBuildUsesExactSourceSlicesAfterInsertionAndDeletion(t *testing.T) {
	oldLines := make([]string, 160)
	for i := range oldLines {
		oldLines[i] = fmt.Sprintf("record-%03d\n", i+1)
	}
	headLines := append([]string(nil), oldLines...)
	headLines = append(headLines[:4], append([]string{"inserted-record\n"}, headLines[4:]...)...)
	headLines = append(headLines[:29], headLines[30:]...)
	headLines[105] = "modified-record\n"
	before, head := strings.Join(oldLines, ""), strings.Join(headLines, "")
	s := snapshot([]source.Change{{ID: 1, Path: "records.txt", Before: true, Head: true}}, map[string]string{"records.txt": head}, map[string]string{"records.txt": before})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	file := p.Files[0]
	assertExactSourceSlices(t, file.Before, before)
	assertExactSourceSlices(t, file.Head, head)
}

func TestBuildKeepsBeforeAndHeadGoExpansionsOnTheirOwnSide(t *testing.T) {
	build := func(returnLine string) string {
		lines := []string{"package p\n", "\n", "// Contract documents the behavior.\n", "func Contract() {\n"}
		for i := 0; i < 100; i++ {
			lines = append(lines, fmt.Sprintf("\t// context %03d\n", i))
		}
		lines = append(lines, "\t"+returnLine+"\n", "}\n")
		return strings.Join(lines, "")
	}
	before, head := build("return"), build("panic(\"changed\")")
	s := snapshot([]source.Change{{ID: 1, Path: "contract.go", Before: true, Head: true}}, map[string]string{"contract.go": head}, map[string]string{"contract.go": before})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	assertExactSourceSlices(t, p.Files[0].Before, before)
	assertExactSourceSlices(t, p.Files[0].Head, head)
	if len(p.Files[0].Before) == 0 || len(p.Files[0].Head) == 0 {
		t.Fatal("expected excerpts on both source sides")
	}
}

func TestBuildReportsSmallFallbackDiffAsComplete(t *testing.T) {
	oldLines := make([]string, 600)
	for i := range oldLines {
		oldLines[i] = fmt.Sprintf("line-%03d\n", i)
	}
	headLines := append([]string(nil), oldLines...)
	headLines[300] = "changed-line\n"
	s := snapshot([]source.Change{{ID: 1, Path: "large.txt", Before: true, Head: true}}, map[string]string{"large.txt": strings.Join(headLines, "")}, map[string]string{"large.txt": strings.Join(oldLines, "")})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Complete {
		t.Fatal("fully represented short fallback diff was marked incomplete")
	}
	if !p.ContainsHeadLine(1, 301) {
		t.Fatal("fallback omitted actual changed line")
	}
}

func TestBuildRejectsOutOfRangeBudgetAndUsesDefaultForZero(t *testing.T) {
	head := "package p\nfunc F() {}\n"
	s := snapshot([]source.Change{{ID: 1, Path: "f.go", Head: true}}, map[string]string{"f.go": head}, map[string]string{})
	for _, budget := range []int{-1, minBudget - 1, maxBudget + 1} {
		if _, err := Build(s, budget); err == nil {
			t.Fatalf("budget %d accepted", budget)
		}
	}
	p, err := Build(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.SelectedBytes > defaultBudget {
		t.Fatal("default budget exceeded")
	}
}

func TestBuildModeOnlySnapshotHasNoSemanticEvidence(t *testing.T) {
	content := "package p\nfunc F() {}\n"
	s := snapshot([]source.Change{{ID: 1, Path: "mode.go", Before: true, Head: true}}, map[string]string{"mode.go": content}, map[string]string{"mode.go": content})
	p, err := Build(s, defaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Files) != 0 || p.Complete {
		t.Fatal("unchanged content should return an incomplete empty packet")
	}
}

func assertExactSourceSlices(t *testing.T, excerpts []Excerpt, content string) {
	t.Helper()
	lines := splitLines(content)
	for _, excerpt := range excerpts {
		start := excerpt.Start - 1
		end := start + lineCount(excerpt.Text)
		if start < 0 || end > len(lines) || strings.Join(lines[start:end], "") != excerpt.Text {
			t.Fatalf("excerpt at line %d does not match its original source", excerpt.Start)
		}
	}
}
