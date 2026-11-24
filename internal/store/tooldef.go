package store

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// ErrBadTool is returned for a tool definition that a sidecar would refuse
// or misread. The message names the field, never the value given: a base
// URL or path can carry a secret by mistake (userinfo, a query token), and
// an error must not repeat it.
var ErrBadTool = errors.New("store: bad tool definition")

// The limits of a tool definition. The rules mirror what the sidecar checks
// before it sends a call (vbcdx-sidecar egress: target, allowed,
// slot_header, timeout_of), and are stricter where that is simpler; a
// definition valid here is one the sidecar can use.
const (
	maxActions     = 64
	maxSlots       = 8
	maxInputs      = 32
	minTimeoutMs   = 100
	maxTimeoutMs   = 120_000
	maxPerMinute   = 100_000
	maxNameLen     = 64
	maxDisplayLen  = 200
	maxDescription = 2000
	maxPathLen     = 512
	maxHostLen     = 253
)

// actionMethods are the methods an action may name, as the sidecar compares
// them (upper case, exactly).
var actionMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// slotSchemes are the values a header slot may put before the key.
// "" sends the key alone.
var slotSchemes = map[string]bool{"": true, "Bearer": true, "Basic": true, "Token": true}

// inputTypes are the types an action input may declare (shown to agents;
// resolve doesn't read them).
var inputTypes = map[string]bool{"string": true, "number": true, "integer": true, "boolean": true, "object": true, "array": true}

// reservedHeaders are the headers the sidecar sets itself or that frame the
// request (its RESERVED list): a slot may not name one.
var reservedHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"keep-alive": true, "upgrade": true, "te": true, "trailer": true, "expect": true,
	"proxy-authorization": true, "proxy-connection": true, "content-type": true,
	"accept": true, "user-agent": true, "cookie": true,
}

func badTool(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadTool, fmt.Sprintf(format, a...))
}

// ValidateToolSnapshot checks a tool definition and returns it with its
// privateAllow in canonical form. It is the one check for a definition,
// used by `keyhole load`, `tools create` and `tools publish`.
func ValidateToolSnapshot(t ToolSnapshot) (ToolSnapshot, error) {
	if !isName(t.InternalName) {
		return ToolSnapshot{}, badTool("internalName must be 1-%d lower-case letters, digits, '.', '_' or '-', starting with a letter or digit", maxNameLen)
	}
	if strings.TrimSpace(t.DisplayName) == "" || len(t.DisplayName) > maxDisplayLen || hasControl(t.DisplayName) {
		return ToolSnapshot{}, badTool("displayName must be 1-%d characters, with no control characters", maxDisplayLen)
	}
	if len(t.Description) > maxDescription || hasControl(strings.ReplaceAll(t.Description, "\n", "")) {
		return ToolSnapshot{}, badTool("description must be at most %d characters, with no control characters but newlines", maxDescription)
	}
	if err := checkBaseURL(t.BaseURL); err != nil {
		return ToolSnapshot{}, err
	}
	if t.TimeoutMs < minTimeoutMs || t.TimeoutMs > maxTimeoutMs {
		return ToolSnapshot{}, badTool("timeoutMs must be between %d and %d", minTimeoutMs, maxTimeoutMs)
	}
	if t.PerMinute < 1 || t.PerMinute > maxPerMinute {
		return ToolSnapshot{}, badTool("perMinute must be between 1 and %d", maxPerMinute)
	}
	if len(t.Actions) == 0 || len(t.Actions) > maxActions {
		return ToolSnapshot{}, badTool("a tool needs 1-%d actions", maxActions)
	}
	ids := map[string]bool{}
	routes := map[string]bool{}
	for i, a := range t.Actions {
		if !isName(a.ID) || ids[a.ID] {
			return ToolSnapshot{}, badTool("actions[%d].id must be a unique name (1-%d lower-case letters, digits, '.', '_' or '-')", i, maxNameLen)
		}
		ids[a.ID] = true
		if !actionMethods[a.Method] {
			return ToolSnapshot{}, badTool("actions[%d].method must be GET, POST, PUT, PATCH or DELETE", i)
		}
		if err := checkActionPath(a.Path); err != nil {
			return ToolSnapshot{}, fmt.Errorf("%w (actions[%d].path)", err, i)
		}
		if routes[a.Method+" "+a.Path] {
			return ToolSnapshot{}, badTool("actions[%d] repeats the method and path of an earlier action", i)
		}
		routes[a.Method+" "+a.Path] = true
		if len(a.Summary) > maxDisplayLen || hasControl(a.Summary) {
			return ToolSnapshot{}, badTool("actions[%d].summary must be at most %d characters, with no control characters", i, maxDisplayLen)
		}
		if len(a.Inputs) > maxInputs {
			return ToolSnapshot{}, badTool("actions[%d] has more than %d inputs", i, maxInputs)
		}
		inputs := map[string]bool{}
		pathInputs := map[string]bool{}
		for j, in := range a.Inputs {
			if !isName(in.ID) || !isName(in.Name) || inputs[in.Name] {
				return ToolSnapshot{}, badTool("actions[%d].inputs[%d] needs a name and id (1-%d lower-case letters, digits, '.', '_' or '-'), unique in the action", i, j, maxNameLen)
			}
			inputs[in.Name] = true
			if !inputTypes[in.Type] {
				return ToolSnapshot{}, badTool("actions[%d].inputs[%d].type must be string, number, integer, boolean, object or array", i, j)
			}
			if len(in.Description) > maxDisplayLen || hasControl(in.Description) {
				return ToolSnapshot{}, badTool("actions[%d].inputs[%d].description must be at most %d characters, with no control characters", i, j, maxDisplayLen)
			}
			switch in.In {
			case InPath:
				// One path segment: a scalar.
				if in.Type != "string" && in.Type != "integer" && in.Type != "number" {
					return ToolSnapshot{}, badTool("actions[%d].inputs[%d] goes in the path, so its type must be string, integer or number", i, j)
				}
				pathInputs[in.Name] = true
			case InQuery:
			case InBody:
				if a.Method != "POST" && a.Method != "PUT" && a.Method != "PATCH" {
					return ToolSnapshot{}, badTool("actions[%d].inputs[%d] goes in the body, which only POST, PUT and PATCH send", i, j)
				}
			default:
				return ToolSnapshot{}, badTool("actions[%d].inputs[%d].in must be path, query or body", i, j)
			}
		}
		// Every placeholder is exactly one path input's name, and every
		// path input is a placeholder: a call can't leave a segment unfilled
		// or put a path argument nowhere.
		named := map[string]bool{}
		for _, p := range placeholders(a.Path) {
			if !pathInputs[p] {
				return ToolSnapshot{}, badTool("actions[%d].path has {%s}, but no input named %s goes in the path", i, p, p)
			}
			named[p] = true
		}
		for _, in := range a.Inputs { // in input order, so the error names the first stray
			if in.In == InPath && !named[in.Name] {
				return ToolSnapshot{}, badTool("actions[%d] has the path input %s, but its path has no {%s}", i, in.Name, in.Name)
			}
		}
	}
	if len(t.Slots) == 0 || len(t.Slots) > maxSlots {
		return ToolSnapshot{}, badTool("a tool needs 1-%d slots", maxSlots)
	}
	slotIDs := map[string]bool{}
	slotNames := map[string]bool{}
	for i, sl := range t.Slots {
		if !isName(sl.ID) || slotIDs[sl.ID] || !isName(sl.Name) || slotNames[sl.Name] {
			return ToolSnapshot{}, badTool("slots[%d] needs a unique id and a unique name (1-%d lower-case letters, digits, '.', '_' or '-')", i, maxNameLen)
		}
		slotIDs[sl.ID], slotNames[sl.Name] = true, true
		if sl.Location != "header" {
			return ToolSnapshot{}, badTool("slots[%d].location must be header (the only location a sidecar places)", i)
		}
		if !isToken(sl.Field) {
			return ToolSnapshot{}, badTool("slots[%d].field must be an HTTP header name", i)
		}
		if reservedHeaders[strings.ToLower(sl.Field)] {
			return ToolSnapshot{}, badTool("slots[%d].field is a header the sidecar sets itself", i)
		}
		if !slotSchemes[sl.Scheme] {
			return ToolSnapshot{}, badTool("slots[%d].scheme must be empty, Bearer, Basic or Token", i)
		}
	}
	allow, err := NormalizePrivateAllow(t.PrivateAllow)
	if err != nil {
		return ToolSnapshot{}, err
	}
	t.PrivateAllow = allow
	return t, nil
}

// checkBaseURL accepts https://HOST[:PORT][/BASE] as the sidecar's target()
// does: no userinfo, query, fragment, '%', '\', white space or control
// characters, no empty, '.' or '..' segment in BASE, an optional port
// 1-65535, and a host that is a DNS name or an IP literal (IPv6 in
// brackets). No trailing '/'.
func checkBaseURL(u string) error {
	bad := badTool("baseUrl must be https://HOST[:PORT][/BASE], with no userinfo, query, fragment, '%%', '\\', spaces or trailing '/'")
	rest, ok := strings.CutPrefix(u, "https://")
	if !ok || rest == "" || strings.ContainsAny(rest, "?#@%\\") || hasSpaceOrControl(rest) || strings.HasSuffix(rest, "/") {
		return bad
	}
	authority, base := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, base = rest[:i], rest[i:]
	}
	if base != "" {
		for _, seg := range strings.Split(base, "/")[1:] {
			if seg == "" || seg == "." || seg == ".." {
				return bad
			}
		}
	}
	host, port := authority, ""
	if v6, ok := strings.CutPrefix(authority, "["); ok {
		inner, after, ok := strings.Cut(v6, "]")
		if !ok {
			return bad
		}
		ip, err := netip.ParseAddr(inner)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return bad
		}
		if after != "" {
			p, ok := strings.CutPrefix(after, ":")
			if !ok {
				return bad
			}
			port = p
		}
		host = ""
	} else {
		if strings.Count(authority, ":") > 1 {
			return bad
		}
		if h, p, ok := strings.Cut(authority, ":"); ok {
			host, port = h, p
		}
		if !isHost(host) {
			return bad
		}
	}
	if port != "" {
		// Base 10 ParseUint takes digits only: no sign, space or '_'.
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return bad
		}
	} else if strings.HasSuffix(authority, ":") {
		return bad
	}
	return nil
}

// isHost is a DNS name (labels of letters, digits and '-', not starting or
// ending with '-', 1-63 each, 253 in all, the last not all digits) or a
// canonical dotted-quad IPv4 literal. A name whose last label is all digits
// isn't a DNS name, and isn't an IP address either unless it is a dotted
// quad: the sidecar refuses those (2130706433, 0177.0.0.1, 127.1, …) as
// "not a host", and so does this. Hex or mixed spellings whose last label
// isn't all digits (0x7f000001, 127.0x1) are names the sidecar resolves, and
// then judges the address they resolve to.
func isHost(h string) bool {
	if h == "" || len(h) > maxHostLen {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Is4()
	}
	labels := strings.Split(h, ".")
	if last := labels[len(labels)-1]; last != "" && strings.Trim(last, "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// checkActionPath accepts an absolute path the sidecar's allowed() can
// match: '/'-separated segments, each either a literal of RFC 3986
// unreserved characters (letters, digits, '-', '.', '_', '~') that is not
// '.' or '..', or a template {name} of letters, digits and '_'. "/" alone is
// a valid path.
func checkActionPath(p string) error {
	bad := badTool("an action path must be /SEG[/SEG…], each SEG unreserved characters (letters, digits, - . _ ~) or {name}, with no '%%', '\\', query or '.'/'..' segment")
	if len(p) == 0 || len(p) > maxPathLen || p[0] != '/' {
		return bad
	}
	if p == "/" {
		return nil
	}
	for _, seg := range strings.Split(p, "/")[1:] {
		if seg == "" || seg == "." || seg == ".." {
			return bad
		}
		if name, ok := strings.CutPrefix(seg, "{"); ok {
			name, ok = strings.CutSuffix(name, "}")
			if !ok || name == "" {
				return bad
			}
			for i := 0; i < len(name); i++ {
				c := name[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
					return bad
				}
			}
			continue
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
				return bad
			}
		}
	}
	return nil
}

// isName is 1-64 of lower-case letters, digits, '.', '_' and '-', starting
// with a letter or digit.
func isName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i > 0 {
			ok = ok || c == '.' || c == '_' || c == '-'
		}
		if !ok {
			return false
		}
	}
	return true
}

// isToken is an HTTP token (RFC 9110 tchar), the syntax of a header name.
func isToken(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// hasSpaceOrControl is the sidecar's target() test: any character that is
// Unicode White_Space (Rust is_whitespace = Go unicode.IsSpace) or a
// control, category Cc (Rust is_control = Go unicode.IsControl, which
// covers C0, DEL and the C1 range U+0080–U+009F).
func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// placeholders is the names of the {x} segments of an action path that
// passed checkActionPath, in order.
func placeholders(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if name, ok := strings.CutPrefix(seg, "{"); ok {
			out = append(out, strings.TrimSuffix(name, "}"))
		}
	}
	return out
}
