// Package npmreadme carries the README a release ships inside its npm package.
// npm includes a README.md that is present in the package directory, whatever
// that package's "files" field lists, and shows it on the package's page. The
// text is a file of its own so it can be edited without touching the release
// code that writes it into the packed tree.
package npmreadme

import _ "embed"

// README is the README.md of the @vbcdx/keyhole package.
//
//go:embed README.md
var README []byte
