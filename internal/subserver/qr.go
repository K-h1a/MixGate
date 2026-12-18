package subserver

import (
	"fmt"
	"html/template"
	"strings"

	"github.com/skip2/go-qrcode"
)

func QRSVG(content string) (template.HTML, bool) {
	if strings.TrimSpace(content) == "" || len(content) > 1800 {
		return "", false
	}
	code, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", false
	}
	code.DisableBorder = true
	bitmap := code.Bitmap()
	n := len(bitmap)
	if n == 0 {
		return "", false
	}
	const quiet = 2
	size := n + quiet*2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="%d" height="%d" fill="#ffffff"/><path fill="#000000" d="`, size, size, size, size)
	for y, row := range bitmap {
		x := 0
		for x < len(row) {
			if !row[x] {
				x++
				continue
			}
			start := x
			for x < len(row) && row[x] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+quiet, y+quiet, x-start, x-start)
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String()), true
}
