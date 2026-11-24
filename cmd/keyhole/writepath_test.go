package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VBCDX/keyhole/internal/assertion"
	"github.com/VBCDX/keyhole/internal/envelope"
	"github.com/VBCDX/keyhole/internal/seal"
	"github.com/VBCDX/keyhole/internal/server"
	"github.com/VBCDX/keyhole/internal/store"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// A chat gateway (an Authorization: Bearer slot) and a second tool with a
// different header and no scheme: the two specs the walkthrough writes.
const chatSpec = `{"internalName": "chat", "displayName": "Chat gateway", "description": "",
 "baseUrl": "https://chat.example.invalid",
 "actions": [{"id": "a_models", "method": "GET", "path": "/v1/models", "summary": "List models", "inputs": []},
             {"id": "a_chat", "method": "POST", "path": "/v1/chat/completions", "summary": "Chat", "inputs": []}],
 "slots": [{"id": "s_api", "name": "api_key", "location": "header", "field": "Authorization", "scheme": "Bearer"}],
 "perMinute": 30, "timeoutMs": 60000}`

const weatherSpec = `{"internalName": "weather", "displayName": "Weather", "description": "Forecasts.",
 "baseUrl": "https://weather.example.invalid:8443/api",
 "actions": [{"id": "a_forecast", "method": "GET", "path": "/forecast/{city}", "summary": "A forecast",
   "inputs": [{"id": "i_city", "name": "city", "type": "string", "required": true, "in": "path"}]}],
 "slots": [{"id": "s_key", "name": "weather_key", "location": "header", "field": "X-Api-Key", "scheme": ""}],
 "perMinute": 10, "timeoutMs": 5000}`

// The walkthrough with commands only (no `keyhole load`): an org, a
// workspace, two keys, two tools and two grants, then a real resolve of
// each through the resolve handler, opened as a sidecar opens it.
func TestTheWritePathEndToEnd(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		dir := t.TempDir()
		kekPath := filepath.Join(dir, "kek")
		const chatValue, weatherValue = "sk-CANARY-chat-81aa", "CANARY-weather-2f0c"
		step := func(args []string, stdin io.Reader) string {
			t.Helper()
			var out bytes.Buffer
			if err := run(ctx, args, stdin, &out, nil); err != nil {
				t.Fatalf("%v: %v", args, err)
			}
			return out.String()
		}
		weatherFile := filepath.Join(dir, "weather.json")
		if err := os.WriteFile(weatherFile, []byte(weatherSpec), 0o600); err != nil {
			t.Fatal(err)
		}
		step([]string{"kek", "generate", "--out", kekPath}, nil)
		if got := step([]string{"orgs", "create", "--org", "org_walk", "--name", "Walkthrough"}, nil); got != "organization org_walk created\n" {
			t.Fatalf("orgs create: %q", got)
		}
		step([]string{"workspaces", "create", "--org", "org_walk", "--ws", "ws_walk", "--name", "Agents"}, nil)
		if got := step([]string{"keys", "create", "--org", "org_walk", "--key", "k_chat", "--name", "chat key"}, nil); !strings.Contains(got, "key k_chat created\n") {
			t.Fatalf("keys create: %q", got)
		}
		step([]string{"keys", "create", "--org", "org_walk", "--key", "k_weather", "--name", "weather key"}, nil)
		step([]string{"keys", "put", "--org", "org_walk", "--key", "k_chat", "--kek-file", kekPath}, strings.NewReader(chatValue))
		step([]string{"keys", "put", "--org", "org_walk", "--key", "k_weather", "--kek-file", kekPath}, strings.NewReader(weatherValue))
		if got := step([]string{"tools", "create", "--org", "org_walk", "--tool", "t_chat", "--file", "-"}, strings.NewReader(chatSpec)); !strings.HasPrefix(got, "tool t_chat created: version 1 published") {
			t.Fatalf("tools create: %q", got)
		}
		step([]string{"tools", "create", "--org", "org_walk", "--tool", "t_weather", "--file", weatherFile}, nil)
		if got := step([]string{"grants", "create", "--org", "org_walk", "--ws", "ws_walk", "--tool", "t_chat", "--grant", "gr_chat", "--slot", "api_key=k_chat"}, nil); !strings.HasPrefix(got, "grant gr_chat created, DISABLED") {
			t.Fatalf("grants create: %q", got)
		}
		step([]string{"grants", "create", "--org", "org_walk", "--ws", "ws_walk", "--tool", "t_weather", "--grant", "gr_weather", "--slot", "weather_key=k_weather"}, nil)
		step([]string{"members", "add", "--org", "org_walk", "--ws", "ws_walk", "--sub", "usr_walk"}, nil)

		// A new grant is disabled: the resolve is refused until it's enabled.
		rv := walkResolver(t, b, kekPath)
		if code, _ := rv.resolve(t, "t_chat", "api_key"); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Fatalf("a disabled grant resolved: %d", code)
		}
		step([]string{"grants", "enable", "--org", "org_walk", "--grant", "gr_chat"}, nil)
		step([]string{"grants", "enable", "--org", "org_walk", "--grant", "gr_weather"}, nil)
		if got := step([]string{"grants", "list", "--org", "org_walk"}, nil); got !=
			"gr_chat ws=ws_walk tool=t_chat enabled api_key=k_chat\ngr_weather ws=ws_walk tool=t_weather enabled weather_key=k_weather\n" {
			t.Fatalf("grants list: %q", got)
		}

		for _, c := range []struct {
			tool, slot, value string
			want              walkTool
		}{
			{"t_chat", "api_key", chatValue, walkTool{Version: 1, BaseURL: "https://chat.example.invalid", TimeoutMs: 60000,
				Actions: []walkAction{{"GET", "/v1/models"}, {"POST", "/v1/chat/completions"}},
				Slot:    walkSlot{"header", "Authorization", "Bearer"}, PrivateAllow: []string{}}},
			{"t_weather", "weather_key", weatherValue, walkTool{Version: 1, BaseURL: "https://weather.example.invalid:8443/api", TimeoutMs: 5000,
				Actions: []walkAction{{"GET", "/forecast/{city}"}},
				Slot:    walkSlot{"header", "X-Api-Key", ""}, PrivateAllow: []string{}}},
		} {
			code, rep := rv.resolve(t, c.tool, c.slot)
			if code != http.StatusOK {
				t.Fatalf("%s: status %d", c.tool, code)
			}
			if got, _ := json.Marshal(rep.Tool); string(got) != string(mustJSON(t, c.want)) {
				t.Fatalf("%s: tool = %s", c.tool, got)
			}
			got, err := seal.Open(rv.eph, rep.Sealed, seal.AAD(rep.JTI, c.tool, c.slot, rep.Tool.def()))
			if err != nil || string(got) != c.value {
				t.Fatalf("%s: the sidecar opens %q, %v", c.tool, got, err)
			}
		}
	})
}

type walkAction struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type walkSlot struct {
	Location string `json:"location"`
	Field    string `json:"field"`
	Scheme   string `json:"scheme"`
}

// walkTool and walkReply are the resolve reply as a sidecar reads it.
type walkTool struct {
	Version      int          `json:"version"`
	BaseURL      string       `json:"base_url"`
	TimeoutMs    int          `json:"timeout_ms"`
	Actions      []walkAction `json:"actions"`
	Slot         walkSlot     `json:"slot"`
	PrivateAllow []string     `json:"private_allow"`
}

func (w walkTool) def() seal.ToolDef {
	d := seal.ToolDef{Version: w.Version, BaseURL: w.BaseURL, TimeoutMs: w.TimeoutMs,
		SlotLocation: w.Slot.Location, SlotField: w.Slot.Field, SlotScheme: w.Slot.Scheme, PrivateAllow: w.PrivateAllow}
	for _, a := range w.Actions {
		d.Actions = append(d.Actions, seal.Action{Method: a.Method, Path: a.Path})
	}
	return d
}

type walkReply struct {
	Sealed seal.Sealed `json:"sealed"`
	JTI    string      `json:"jti"`
	Tool   walkTool    `json:"tool"`
}

type walkRig struct {
	h   http.Handler
	sk  ed25519.PrivateKey
	eph *ecdh.PrivateKey
	pub string
	n   int
}

// walkResolver is the real resolve handler on the walkthrough's store, with
// a control-plane key of the test's own.
func walkResolver(t *testing.T, b storetest.Backend, kekPath string) *walkRig {
	t.Helper()
	st := storetest.Open(t, b)
	kek, err := envelope.LoadKEK(kekPath)
	if err != nil {
		t.Fatal(err)
	}
	stores, err := store.NewStoreTypes(st.LocalType(kek))
	if err != nil {
		t.Fatal(err)
	}
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	jwks := mustJSON(t, map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64.EncodeToString(pub)}}})
	rv := &server.Resolver{Store: st, Stores: stores, Verifier: assertion.New("keyhole", jwks, nil, assertion.NewMemoryReplay()),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &walkRig{h: rv.Handler(), sk: sk, eph: eph, pub: b64.EncodeToString(eph.PublicKey().Bytes())}
}

// resolve asks for tool's slot as usr_walk, with a fresh assertion.
func (r *walkRig) resolve(t *testing.T, tool, slot string) (int, walkReply) {
	t.Helper()
	r.n++
	b64 := base64.RawURLEncoding
	now := time.Now().Unix()
	h := mustJSON(t, map[string]any{"alg": "EdDSA", "typ": assertion.Typ, "kid": "k1"})
	p := mustJSON(t, map[string]any{"iss": assertion.Issuer, "aud": "keyhole", "iat": now, "exp": now + 60,
		"jti": "req_walk_" + strings.Repeat("x", r.n), "sub": "usr_walk", "kind": "user", "sidecar": "sc_walk",
		"org": map[string]any{"id": "org_walk", "role": "member"}})
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	jws := in + "." + b64.EncodeToString(ed25519.Sign(r.sk, []byte(in)))
	body := mustJSON(t, map[string]string{"tool": tool, "slot": slot, "eph_pub": r.pub})
	req := httptest.NewRequest(http.MethodPost, "/orgs/org_walk/resolve", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(server.AssertionHeader, jws)
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	var rep walkReply
	if w.Code == http.StatusOK {
		if strings.Contains(w.Body.String(), "CANARY") {
			t.Fatalf("%s: the reply holds the value in clear", tool)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, rep
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The write commands refuse bad input with an exit code and a fixed message
// that never repeats a value from the spec, and write nothing.
func TestTheWritePathRefusals(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		t.Setenv("DATABASE_URL", b.URL)
		ctx := context.Background()
		const canary = "CANARY-spec-9a3e"
		var out bytes.Buffer
		do := func(args []string, stdin io.Reader) error {
			out.Reset()
			return run(ctx, args, stdin, &out, nil)
		}
		for _, a := range [][]string{
			{"orgs", "create", "--org", "org_r", "--name", "R"},
			{"workspaces", "create", "--org", "org_r", "--ws", "ws_r", "--name", "R"},
			{"keys", "create", "--org", "org_r", "--key", "k_r", "--name", "r"},
		} {
			if err := do(a, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := do([]string{"tools", "create", "--org", "org_r", "--tool", "t_r", "--file", "-"}, strings.NewReader(chatSpec)); err != nil {
			t.Fatal(err)
		}
		userinfo := strings.Replace(chatSpec, "https://chat.example.invalid", "https://u:"+canary+"@chat.example.invalid", 1)
		cases := []struct {
			name  string
			args  []string
			stdin string
			code  int
			want  string
		}{
			{"orgs: no verb", []string{"orgs"}, "", exitUsage, "usage: keyhole orgs create"},
			{"orgs: missing --name", []string{"orgs", "create", "--org", "org_x"}, "", exitUsage, "usage: keyhole orgs create"},
			{"orgs: a bad id", []string{"orgs", "create", "--org", "acme", "--name", "A"}, "", exitUsage, "an organization id is org_"},
			{"orgs: a used id", []string{"orgs", "create", "--org", "org_r", "--name", "R"}, "", exitFailure, "organization org_r already exists"},
			{"workspaces: no verb", []string{"workspaces", "list"}, "", exitUsage, "usage: keyhole workspaces create"},
			{"workspaces: missing --ws", []string{"workspaces", "create", "--org", "org_r", "--name", "W"}, "", exitUsage, "usage: keyhole workspaces create"},
			{"workspaces: no org", []string{"workspaces", "create", "--org", "org_nope", "--ws", "ws_x", "--name", "W"}, "", exitFailure, "no active organization org_nope"},
			{"keys create: missing --name", []string{"keys", "create", "--org", "org_r", "--key", "k_x"}, "", exitUsage, "usage: keyhole keys create"},
			{"keys create: a used id", []string{"keys", "create", "--org", "org_r", "--key", "k_r", "--name", "other"}, "", exitFailure, "key k_r already exists"},
			{"tools: no verb", []string{"tools"}, "", exitUsage, "usage: keyhole tools create|publish|private-allow"},
			{"tools create: no --file", []string{"tools", "create", "--org", "org_r", "--tool", "t_x"}, "", exitUsage, "usage: keyhole tools create|publish"},
			{"tools create: a missing file", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", filepath.Join(t.TempDir(), "absent.json")}, "", exitFailure, "--file: "},
			{"tools create: no stdin", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, "\x00nil", exitUsage, "no standard input"},
			{"tools create: empty", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, "", exitUsage, "not a tool spec: empty"},
			{"tools create: bad JSON", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, `{"internalName": "x",` + canary, exitUsage, "invalid JSON at byte"},
			{"tools create: a wrong type", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, `{"timeoutMs": "` + canary + `"}`, exitUsage, "field timeoutMs has the wrong type"},
			{"tools create: an unknown field", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, `{"token": "` + canary + `"}`, exitUsage, `an unknown field "token"`},
			{"tools create: two values", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, chatSpec + chatSpec, exitUsage, "more than one JSON value"},
			{"tools create: too big", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, strings.Repeat(" ", maxSpec+1), exitUsage, "the spec is over"},
			{"tools create: userinfo in the URL", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, userinfo, exitUsage, "baseUrl must be https://"},
			{"tools create: privateAllow", []string{"tools", "create", "--org", "org_r", "--tool", "t_x", "--file", "-"}, strings.Replace(chatSpec, `"perMinute"`, `"privateAllow": ["10.0.0.0/8"], "perMinute"`, 1), exitUsage, "use `keyhole tools private-allow`"},
			{"tools create: a used id", []string{"tools", "create", "--org", "org_r", "--tool", "t_r", "--file", "-"}, chatSpec, exitFailure, "a tool t_r already exists"},
			{"tools publish: an unknown tool", []string{"tools", "publish", "--org", "org_r", "--tool", "t_nope", "--file", "-"}, chatSpec, exitFailure, "no published tool t_nope in organization org_r"},
			{"tools publish: a bad spec", []string{"tools", "publish", "--org", "org_r", "--tool", "t_r", "--file", "-"}, userinfo, exitUsage, "baseUrl must be https://"},
			{"grants create: no --slot", []string{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "gr_r"}, "", exitUsage, "usage: keyhole grants create"},
			{"grants create: a bad --slot", []string{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "gr_r", "--slot", "api_key"}, "", exitUsage, "--slot"},
			{"grants create: a slot twice", []string{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "gr_r", "--slot", "api_key=k_r", "--slot", "api_key=k_r"}, "", exitUsage, "--slot"},
			{"grants create: a bad grant id", []string{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "grant", "--slot", "api_key=k_r"}, "", exitUsage, "a grant id is gr_"},
			{"grants create: an unknown key", []string{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "gr_r", "--slot", "api_key=k_nope"}, "", exitFailure, "no active key k_nope in organization org_r"},
			{"grants: an unknown verb", []string{"grants", "drop"}, "", exitUsage, "usage: keyhole grants create|disable|enable|list"},
		}
		for _, c := range cases {
			var in io.Reader = strings.NewReader(c.stdin)
			if c.stdin == "\x00nil" {
				in = nil
			}
			err := do(c.args, in)
			if err == nil || exitCode(err) != c.code || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v (code %d, want %d and %q)", c.name, err, exitCode(err), c.code, c.want)
				continue
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(out.String(), canary) {
				t.Errorf("%s: the error repeats the spec's value: %v", c.name, err)
			}
		}
		// None of the refusals wrote a row: still one tool and no grant.
		var tools, grants int
		if err := rawDB(t, b).QueryRow(`SELECT (SELECT COUNT(*) FROM tools), (SELECT COUNT(*) FROM grants)`).Scan(&tools, &grants); err != nil || tools != 1 || grants != 0 {
			t.Fatalf("%d tools, %d grants after the refusals (%v)", tools, grants, err)
		}
		// publish with the same spec changes nothing; a new base URL is v2.
		if err := do([]string{"tools", "publish", "--org", "org_r", "--tool", "t_r", "--file", "-"}, strings.NewReader(chatSpec)); err != nil || out.String() != "tool t_r version 1 already has this definition; nothing changed\n" {
			t.Fatalf("an unchanged publish: %q, %v", out.String(), err)
		}
		moved := strings.Replace(chatSpec, "chat.example", "chat2.example", 1)
		if err := do([]string{"tools", "publish", "--org", "org_r", "--tool", "t_r", "--file", "-"}, strings.NewReader(moved)); err != nil ||
			out.String() != "tool t_r version 2 published; 0 enabled grant(s) use it\nnote: a new host, so its private-address list was dropped; set it again with `keyhole tools private-allow` if it needs one\n" {
			t.Fatalf("a publish to a new host, no grant following: %q, %v", out.String(), err)
		}
		// With an enabled grant following, a new host needs --move-grants.
		for _, a := range [][]string{
			{"grants", "create", "--org", "org_r", "--ws", "ws_r", "--tool", "t_r", "--grant", "gr_r", "--slot", "api_key=k_r"},
			{"grants", "enable", "--org", "org_r", "--grant", "gr_r"},
		} {
			if err := do(a, nil); err != nil {
				t.Fatal(err)
			}
		}
		third := strings.Replace(chatSpec, "chat.example", "chat3.example", 1)
		err := do([]string{"tools", "publish", "--org", "org_r", "--tool", "t_r", "--file", "-"}, strings.NewReader(third))
		if err == nil || exitCode(err) != exitFailure || !strings.Contains(err.Error(), "sends to another host, and 1 enabled grant(s); nothing published") || !strings.Contains(err.Error(), "--move-grants") {
			t.Fatalf("a new host with an enabled grant: %v", err)
		}
		if err := do([]string{"tools", "publish", "--org", "org_r", "--tool", "t_r", "--move-grants", "--file", "-"}, strings.NewReader(third)); err != nil ||
			!strings.HasPrefix(out.String(), "tool t_r version 3 published; 1 enabled grant(s) use it\n") {
			t.Fatalf("a confirmed move: %q, %v", out.String(), err)
		}
		// A used grant id, in another workspace of the same org: exit 1, named.
		if err := do([]string{"workspaces", "create", "--org", "org_r", "--ws", "ws_r2", "--name", "R2"}, nil); err != nil {
			t.Fatal(err)
		}
		if err := do([]string{"grants", "create", "--org", "org_r", "--ws", "ws_r2", "--tool", "t_r", "--grant", "gr_r", "--slot", "api_key=k_r"}, nil); err == nil ||
			exitCode(err) != exitFailure || !strings.Contains(err.Error(), "grant gr_r,") {
			t.Fatalf("a used grant id: %v", err)
		}
		// --move-grants means nothing to create: a usage error.
		if err := do([]string{"tools", "create", "--org", "org_r", "--tool", "t_q", "--move-grants", "--file", "-"}, strings.NewReader(chatSpec)); exitCode(err) != exitUsage {
			t.Fatalf("create --move-grants: %v", err)
		}
	})
}
