// Package web embeds the built web app (web/dist, produced by
// `npm run build`) into the Go binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built web app's files, rooted at dist/.
func Dist() fs.FS {
	sub, _ := fs.Sub(dist, "dist") // a fixed, valid path in the embed: it can't fail
	return sub
}
