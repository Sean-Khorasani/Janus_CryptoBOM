// Package reportpdf renders small, dependency-free PDF 1.4 text reports for
// executive posture summaries and scheduled email attachments.
package reportpdf

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

const (
	pageWidth       = 595.28
	pageHeight      = 841.89
	marginLeft      = 48.0
	titleY          = 798.0
	firstLineY      = 768.0
	lineLeading     = 13.5
	maxLinesPerPage = 50
	wrapRunes       = 94
)

func escapePDFText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		case r >= 160 && r <= 255:
			oct := strconv.FormatInt(int64(r), 8)
			for len(oct) < 3 {
				oct = "0" + oct
			}
			b.WriteString("\\" + oct)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func wrapLine(line string, width int) []string {
	runes := []rune(line)
	if len(runes) <= width {
		return []string{strings.TrimRight(string(runes), " \t")}
	}
	var out []string
	for len(runes) > width {
		cut := width
		// Prefer breaking on a space within the last 25 runes of the window.
		for i := width - 1; i >= width-25 && i >= 0; i-- {
			if runes[i] == ' ' {
				cut = i + 1
				break
			}
		}
		out = append(out, strings.TrimRight(string(runes[:cut]), " \t"))
		runes = runes[cut:]
		// Skip leading spaces on continuation lines.
		trimmed := 0
		for trimmed < len(runes) && runes[trimmed] == ' ' {
			trimmed++
		}
		runes = runes[trimmed:]
	}
	out = append(out, string(runes))
	return out
}

func pageContent(title string, lines []string) string {
	var b strings.Builder
	b.WriteString("0.2 w 0.8 G 48 787 m 547 787 l S\n")
	b.WriteString("BT /F2 13 Tf 1 0 0 1 ")
	b.WriteString(strconv.FormatFloat(marginLeft, 'f', 2, 64) + " " + strconv.FormatFloat(titleY, 'f', 2, 64))
	b.WriteString(" Tm (" + escapePDFText(title) + ") Tj ET\n")
	b.WriteString("BT /F1 10 Tf 0 g\n")
	y := firstLineY
	for _, line := range lines {
		b.WriteString("1 0 0 1 " + strconv.FormatFloat(marginLeft, 'f', 2, 64) + " " +
			strconv.FormatFloat(y, 'f', 2, 64) + " Tm (" + escapePDFText(line) + ") Tj\n")
		y -= lineLeading
	}
	b.WriteString("ET\n")
	return b.String()
}

// RenderTextPDF builds a valid PDF 1.4 document with a bold running title and
// Helvetica body lines wrapped and paginated across A4 pages.
func RenderTextPDF(title string, lines []string) []byte {
	if strings.TrimSpace(title) == "" {
		title = "Janus CryptoBOM report"
	}
	wrapped := make([]string, 0, len(lines))
	for _, raw := range lines {
		// Normalize CRLF before splitting.
		norm := strings.ReplaceAll(raw, "\r\n", "\n")
		for _, part := range strings.Split(norm, "\n") {
			wrapped = append(wrapped, wrapLine(part, wrapRunes)...)
		}
	}
	if len(wrapped) == 0 {
		wrapped = []string{"(no data)"}
	}
	pageCount := (len(wrapped) + maxLinesPerPage - 1) / maxLinesPerPage

	// Object layout: 1=Catalog, 2=Pages, 3=Font F1, 4=Font F2,
	// then (5+2*i)=Page i, (6+2*i)=Contents i.
	totalObjs := 4 + 2*pageCount
	objects := make([]string, totalObjs+1)
	objects[1] = "<< /Type /Catalog /Pages 2 0 R >>"
	kids := make([]string, 0, pageCount)
	for i := 0; i < pageCount; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", 5+2*i))
	}
	objects[2] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pageCount)
	objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
	objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
	for i := 0; i < pageCount; i++ {
		pageObjID := 5 + 2*i
		contentObjID := 6 + 2*i
		start := i * maxLinesPerPage
		end := start + maxLinesPerPage
		if end > len(wrapped) {
			end = len(wrapped)
		}
		objects[pageObjID] = fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			pageWidth, pageHeight, contentObjID)
		stream := pageContent(title, wrapped[start:end])
		objects[contentObjID] = fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream)
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, totalObjs+1)
	for id := 1; id <= totalObjs; id++ {
		offsets[id] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, objects[id])
	}
	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", totalObjs+1)
	buf.WriteString("0000000000 65535 f \n")
	for id := 1; id <= totalObjs; id++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs+1, xrefOffset)
	return buf.Bytes()
}
