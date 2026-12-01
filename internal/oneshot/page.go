package oneshot

import (
	"embed"
	"io/fs"
)

// page is the Vite build of the recipient page (ui/share.html, make ui). It
// is committed so a plain go build embeds it.
//
//go:embed page
var page embed.FS

// Page returns the recipient page: index.html and assets/.
func Page() fs.FS {
	sub, err := fs.Sub(page, "page")
	if err != nil {
		panic(err)
	}
	return sub
}
