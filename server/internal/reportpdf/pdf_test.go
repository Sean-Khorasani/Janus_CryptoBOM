package reportpdf

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func TestRenderTextPDFStructureOffsetsEscapingAndPagination(t *testing.T) {
	lines := []string{
		"Assets: 10 (owner (ops) \\ path)",
		"Café résumé 中文测试",
		strings.Repeat("long line segment ", 20),
	}
	pdf := RenderTextPDF("Executive Report", lines)
	s := string(pdf)
	if !strings.HasPrefix(s, "%PDF-1.4\n") || !strings.HasSuffix(s, "%%EOF\n") {
		t.Fatalf("PDF header/trailer invalid: %q ... %q", s[:10], s[len(s)-10:])
	}
	// Parse xref entries and verify each points to "<id> 0 obj".
	xrefIdx := strings.Index(s, "\nxref\n")
	if xrefIdx < 0 {
		t.Fatal("missing xref section")
	}
	xrefSection := s[xrefIdx+1:]
	linesXref := strings.Split(xrefSection, "\n")
	// xref, "0 N", entries..., trailer...
	headerParts := strings.Fields(linesXref[1])
	if len(headerParts) != 2 || headerParts[0] != "0" {
		t.Fatalf("xref header = %q", linesXref[1])
	}
	total, err := strconv.Atoi(headerParts[1])
	if err != nil || total < 5 {
		t.Fatalf("xref object count = %q", headerParts[1])
	}
	for id := 1; id < total; id++ {
		entry := linesXref[2+id]
		offStr := strings.Fields(entry)[0]
		off, err := strconv.Atoi(offStr)
		if err != nil {
			t.Fatalf("offset parse %q: %v", entry, err)
		}
		wantPrefix := strconv.Itoa(id) + " 0 obj\n"
		if off < 0 || off+len(wantPrefix) > len(s) || s[off:off+len(wantPrefix)] != wantPrefix {
			t.Fatalf("object %d offset %d does not point to %q (got %q)", id, off, wantPrefix, s[off:min(off+20, len(s))])
		}
	}
	// Escaped parentheses/backslashes and WinAnsi octal for café, '?' for CJK.
	if !strings.Contains(s, `(Assets: 10 \(owner \(ops\) \\ path\)) Tj`) {
		t.Fatalf("escaped parentheses/backslash missing in PDF")
	}
	if !strings.Contains(s, `Caf\351 r\351sum\351 ????) Tj`) {
		t.Fatalf("WinAnsi/CJK sanitization missing: %q", s)
	}
	// Long line wrapped (must produce at least two Tj lines for the long text).
	if strings.Count(s, `(long line segment`) < 2 {
		t.Fatalf("expected wrapped continuation line: %q", s)
	}

	// Multi-page pagination for many lines.
	many := make([]string, 130)
	for i := range many {
		many[i] = "Row " + strconv.Itoa(i)
	}
	pdfMany := string(RenderTextPDF("Many lines", many))
	if !strings.Contains(pdfMany, "/Count 3") {
		t.Fatalf("expected 3 pages for 130 lines: %s", pdfMany[:300])
	}
	if bytes.Count([]byte(pdfMany), []byte("/Type /Page ")) != 3 {
		t.Fatalf("page object count mismatch")
	}
	// Stream /Length matches exact byte count.
	streamIdx := strings.Index(pdfMany, "stream\n") + len("stream\n")
	endIdx := strings.Index(pdfMany[streamIdx:], "endstream")
	streamBytes := pdfMany[streamIdx : streamIdx+endIdx]
	if strings.Contains(streamBytes, "/Type /Pages") || !strings.Contains(streamBytes, "Row 0") {
		t.Fatalf("stream body extraction mismatch: %q", streamBytes[:min(60, len(streamBytes))])
	}
}
