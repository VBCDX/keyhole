// Command keyhole-release packs and signs the Keyhole server's npm release
// (internal/release). It is a CI and release-operator tool, not part of the
// server.
//
//	keyhole-release pack VERSION DIST OUT
//	keyhole-release sign --public-key FILE CHECKSUMS...    (key on stdin)
//	keyhole-release contract-sign --public-key-out FILE CHECKSUMS...
//	keyhole-release verify ROOT PUBLIC-KEY-FILE VERSION
//	keyhole-release keygen --secret-out FILE --public-out FILE
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/VBCDX/keyhole/internal/release"
)

const usage = `usage: keyhole-release <command>

  pack VERSION DIST OUT      pack DIST/keyhole (checked against DIST/SHA256SUMS)
                             into the @vbcdx/keyhole npm packages under OUT (new)
  sign --public-key FILE CHECKSUMS...
                             sign identical checksums.json copies (the --from
                             root's first) with the release key read from stdin:
                             an empty line, then the passwordless minisign secret
                             key file. A key that is not FILE's signs nothing
  contract-sign --public-key-out FILE CHECKSUMS...
                             sign with a throwaway key (the CI contract test)
  verify ROOT PUBLIC-KEY-FILE VERSION
                             check a signed root for every platform
  keygen --secret-out FILE --public-out FILE
                             make a passwordless key (tests only; FILE 0600)
`

// exit is os.Exit; the tests replace it to run main itself.
var exit = os.Exit

func main() {
	if code := exitCode(run(os.Args[1:], os.Stdin, os.Stdout), os.Stderr); code != 0 {
		exit(code)
	}
}

// exitCode reports err on stderr and is the process's exit status: 0 for
// none, 2 for a usage error, 1 for any other.
func exitCode(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "keyhole-release:", err)
	if errors.Is(err, release.ErrUsage) {
		return 2
	}
	return 1
}

// writeKey writes a new key file. Writing a file just created can fail
// only by an I/O error, so the tests replace it.
var writeKey = func(f *os.File, b []byte) error { _, err := f.Write(b); return err }

// closeKey closes it; a close that fails (the data didn't reach the disk)
// counts as a failed write, and the tests replace it to reach that.
var closeKey = (*os.File).Close

// createNew creates path, which must not exist, with mode. An existing
// path (a file, a symlink, dangling or not, or a directory) is refused and
// left as it is.
func createNew(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

// fill writes b to f, just made at path by createNew, and closes it. A
// failed write or close removes the file, and says so if it can't.
func fill(f *os.File, path string, b []byte) error {
	if err := errors.Join(writeKey(f, b), closeKey(f)); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// writeNew creates path (createNew) and writes b to it (fill).
func writeNew(path string, mode os.FileMode, b []byte) error {
	f, err := createNew(path, mode)
	if err != nil {
		return err
	}
	return fill(f, path, b)
}

func usageErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", release.ErrUsage, fmt.Sprintf(format, a...))
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return usageErr("no command\n%s", usage)
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "pack":
		if len(args) != 3 {
			return usageErr("pack VERSION DIST OUT")
		}
		copies, err := release.Pack(args[0], args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "packed %s %s: %s\n", release.Package, args[0], copies[0])
		return nil
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		pub := fs.String("public-key", "", "the pinned public key file")
		if err := fs.Parse(args); err != nil || *pub == "" || fs.NArg() == 0 {
			return usageErr("sign --public-key FILE CHECKSUMS...")
		}
		pinned, err := os.ReadFile(*pub)
		if err != nil {
			return err
		}
		// Read at most one byte past the limit, so an oversized input is refused.
		input, err := io.ReadAll(io.LimitReader(stdin, release.KeyInputMax+1))
		defer func() {
			for i := range input {
				input[i] = 0
			}
		}()
		if err != nil {
			return fmt.Errorf("reading the key from stdin: %w", err)
		}
		comment, err := release.Sign(fs.Args(), input, string(pinned))
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "signed: %s\n", comment)
		return nil
	case "contract-sign":
		fs := flag.NewFlagSet("contract-sign", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		out := fs.String("public-key-out", "", "where the throwaway public key line is written (must not exist)")
		if err := fs.Parse(args); err != nil || *out == "" || fs.NArg() == 0 {
			return usageErr("contract-sign --public-key-out FILE CHECKSUMS...")
		}
		// The public key file is made before anything is signed, so a path
		// that is taken never leaves checksums signed by a lost key.
		f, err := createNew(*out, 0o644)
		if err != nil {
			return err
		}
		pub, err := release.ContractSign(fs.Args())
		if err != nil {
			return errors.Join(err, f.Close(), os.Remove(*out))
		}
		if err := fill(f, *out, []byte(pub+"\n")); err != nil {
			// The key that signed is gone with its public file, so nothing
			// could verify these signatures: remove them as well.
			for _, sum := range fs.Args() {
				err = errors.Join(err, os.Remove(sum+".minisig"))
			}
			return err
		}
		return nil
	case "verify":
		if len(args) != 3 {
			return usageErr("verify ROOT PUBLIC-KEY-FILE VERSION")
		}
		pub, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		for _, p := range release.Platforms {
			if err := release.Verify(args[0], string(pub), args[2], p.ID); err != nil {
				return fmt.Errorf("%s: %w", p.ID, err)
			}
			fmt.Fprintf(stdout, "verified %s %s for %s\n", release.Package, args[2], p.ID)
		}
		return nil
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		secretOut := fs.String("secret-out", "", "the secret key file (0600, must not exist)")
		publicOut := fs.String("public-out", "", "the public key file (must not exist)")
		if err := fs.Parse(args); err != nil || *secretOut == "" || *publicOut == "" || fs.NArg() != 0 {
			return usageErr("keygen --secret-out FILE --public-out FILE")
		}
		sk := release.GenerateKey()
		if err := writeNew(*secretOut, 0o600, sk.File()); err != nil {
			return err
		}
		if err := writeNew(*publicOut, 0o644, []byte(sk.Public().File())); err != nil {
			// Never leave half a key pair; say so if it can't be removed.
			return errors.Join(err, os.Remove(*secretOut))
		}
		return nil
	case "help", "-h", "--help":
		_, err := io.WriteString(stdout, usage)
		return err
	default:
		return usageErr("unknown command %q\n%s", cmd, usage)
	}
}
