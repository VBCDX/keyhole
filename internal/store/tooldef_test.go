package store

import (
	"errors"
	"strings"
	"testing"
)

// validTool is a LiteLLM-shaped definition every rule below edits one field
// of.
func validTool() ToolSnapshot {
	return ToolSnapshot{
		InternalName: "litellm",
		DisplayName:  "LiteLLM",
		Description:  "A chat model gateway.\nTwo lines.",
		BaseURL:      "https://llm.example.invalid",
		Actions: []ToolAction{
			{ID: "a_models", Method: "GET", Path: "/v1/models", Summary: "List models"},
			{ID: "a_chat", Method: "POST", Path: "/v1/chat/completions", Summary: "Chat",
				Inputs: []ToolInput{{ID: "i_model", Name: "model", Type: "string", Required: true, In: InBody}}},
		},
		Slots:     []KeySlot{{ID: "s_key", Name: "api_key", Location: "header", Field: "Authorization", Scheme: "Bearer"}},
		PerMinute: 30,
		TimeoutMs: 60000,
	}
}

func TestValidateToolSnapshotAcceptsAValidDefinition(t *testing.T) {
	for name, edit := range map[string]func(*ToolSnapshot){
		"as is":                 func(*ToolSnapshot) {},
		"a port":                func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid:8443" },
		"a base path":           func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/api/v2" },
		"an IPv4 host":          func(s *ToolSnapshot) { s.BaseURL = "https://192.0.2.10:443" },
		"an IPv6 host":          func(s *ToolSnapshot) { s.BaseURL = "https://[2001:db8::1]:8443" },
		"an IPv6 host, no port": func(s *ToolSnapshot) { s.BaseURL = "https://[2001:db8::1]" },
		"the root path":         func(s *ToolSnapshot) { s.Actions[0].Path = "/" },
		"a template segment": func(s *ToolSnapshot) {
			s.Actions[0].Path = "/v1/models/{model_id}"
			s.Actions[0].Inputs = []ToolInput{{ID: "i_mid", Name: "model_id", Type: "string", Required: true, In: InPath}}
		},
		"unreserved characters":   func(s *ToolSnapshot) { s.Actions[0].Path = "/a-b.c_d~e" },
		"no scheme":               func(s *ToolSnapshot) { s.Slots[0].Scheme = "" },
		"another header":          func(s *ToolSnapshot) { s.Slots[0].Field = "X-Api-Key" },
		"the timeout bounds":      func(s *ToolSnapshot) { s.TimeoutMs = 100 },
		"the other timeout bound": func(s *ToolSnapshot) { s.TimeoutMs = 120000 },
		"no description":          func(s *ToolSnapshot) { s.Description = "" },
		"a canonical allow list":  func(s *ToolSnapshot) { s.PrivateAllow = []string{"10.0.0.0/8"} },
	} {
		s := validTool()
		edit(&s)
		if _, err := ValidateToolSnapshot(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The allow list comes back canonical: sorted, deduplicated.
	s := validTool()
	s.PrivateAllow = []string{"192.168.1.0/24", "10.0.0.0/8", "10.0.0.0/8"}
	got, err := ValidateToolSnapshot(s)
	if err != nil || strings.Join(got.PrivateAllow, ",") != "10.0.0.0/8,192.168.1.0/24" {
		t.Fatalf("%v, %v", got.PrivateAllow, err)
	}
}

func TestValidateToolSnapshotRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*ToolSnapshot)
		want string
	}{
		{"no internal name", func(s *ToolSnapshot) { s.InternalName = "" }, "internalName"},
		{"an upper-case internal name", func(s *ToolSnapshot) { s.InternalName = "LiteLLM" }, "internalName"},
		{"no display name", func(s *ToolSnapshot) { s.DisplayName = "  " }, "displayName"},
		{"a control character in the name", func(s *ToolSnapshot) { s.DisplayName = "Lite\x07LLM" }, "displayName"},
		{"a long description", func(s *ToolSnapshot) { s.Description = strings.Repeat("x", 2001) }, "description"},
		{"a control character in the description", func(s *ToolSnapshot) { s.Description = "a\x00b" }, "description"},
		{"http", func(s *ToolSnapshot) { s.BaseURL = "http://llm.example.invalid" }, "baseUrl"},
		{"no scheme", func(s *ToolSnapshot) { s.BaseURL = "llm.example.invalid" }, "baseUrl"},
		{"no host", func(s *ToolSnapshot) { s.BaseURL = "https://" }, "baseUrl"},
		{"a trailing slash", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/" }, "baseUrl"},
		{"a dot segment", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a/../b" }, "baseUrl"},
		{"an empty segment", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a//b" }, "baseUrl"},
		{"a single-dot segment", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/./b" }, "baseUrl"},
		{"a percent", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/%2e" }, "baseUrl"},
		{"a backslash", func(s *ToolSnapshot) { s.BaseURL = `https://llm.example.invalid\x` }, "baseUrl"},
		{"a space", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a b" }, "baseUrl"},
		{"a unicode space", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a b" }, "baseUrl"},
		{"an ideographic space", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a\u3000b" }, "baseUrl"},
		{"C1 control U+0080", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a\u0080b" }, "baseUrl"},
		{"C1 control U+0090", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a\u0090b" }, "baseUrl"},
		{"C1 control U+009F", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a\u009fb" }, "baseUrl"},
		{"DEL", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/a\u007fb" }, "baseUrl"},
		{"two colons", func(s *ToolSnapshot) { s.BaseURL = "https://a:1:2" }, "baseUrl"},
		{"an empty port", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid:" }, "baseUrl"},
		{"port 0", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid:0" }, "baseUrl"},
		{"a port over 65535", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid:65536" }, "baseUrl"},
		{"a signed port", func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid:+443" }, "baseUrl"},
		{"a bad host character", func(s *ToolSnapshot) { s.BaseURL = "https://llm_example.invalid" }, "baseUrl"},
		{"a hyphen-led label", func(s *ToolSnapshot) { s.BaseURL = "https://-llm.example.invalid" }, "baseUrl"},
		{"a hyphen-ended label", func(s *ToolSnapshot) { s.BaseURL = "https://llm-.example.invalid" }, "baseUrl"},
		{"an empty label", func(s *ToolSnapshot) { s.BaseURL = "https://llm..invalid" }, "baseUrl"},
		{"a long label", func(s *ToolSnapshot) { s.BaseURL = "https://" + strings.Repeat("a", 64) + ".invalid" }, "baseUrl"},
		{"a long host", func(s *ToolSnapshot) { s.BaseURL = "https://" + strings.Repeat("a.", 127) + "aa" }, "baseUrl"},
		{"an unbracketed IPv6", func(s *ToolSnapshot) { s.BaseURL = "https://2001:db8::1" }, "baseUrl"},
		{"an unclosed bracket", func(s *ToolSnapshot) { s.BaseURL = "https://[2001:db8::1" }, "baseUrl"},
		{"a bracketed IPv4", func(s *ToolSnapshot) { s.BaseURL = "https://[192.0.2.1]" }, "baseUrl"},
		{"a bracketed name", func(s *ToolSnapshot) { s.BaseURL = "https://[example]" }, "baseUrl"},
		{"an IPv6 zone", func(s *ToolSnapshot) { s.BaseURL = "https://[fe80::1%25eth0]" }, "baseUrl"},
		{"junk after the bracket", func(s *ToolSnapshot) { s.BaseURL = "https://[2001:db8::1]x" }, "baseUrl"},
		{"an IPv6 port 0", func(s *ToolSnapshot) { s.BaseURL = "https://[2001:db8::1]:0" }, "baseUrl"},
		{"a timeout too short", func(s *ToolSnapshot) { s.TimeoutMs = 99 }, "timeoutMs"},
		{"a timeout too long", func(s *ToolSnapshot) { s.TimeoutMs = 120001 }, "timeoutMs"},
		{"no rate", func(s *ToolSnapshot) { s.PerMinute = 0 }, "perMinute"},
		{"too high a rate", func(s *ToolSnapshot) { s.PerMinute = 100001 }, "perMinute"},
		{"no action", func(s *ToolSnapshot) { s.Actions = nil }, "actions"},
		{"too many actions", func(s *ToolSnapshot) {
			for i := 0; i < 64; i++ {
				s.Actions = append(s.Actions, ToolAction{ID: "x" + strings.Repeat("a", i+1), Method: "GET", Path: "/x" + strings.Repeat("a", i+1)})
			}
		}, "actions"},
		{"an action without an id", func(s *ToolSnapshot) { s.Actions[0].ID = "" }, "actions[0].id"},
		{"two actions with one id", func(s *ToolSnapshot) { s.Actions[1].ID = s.Actions[0].ID }, "actions[1].id"},
		{"a lower-case method", func(s *ToolSnapshot) { s.Actions[0].Method = "get" }, "actions[0].method"},
		{"an unknown method", func(s *ToolSnapshot) { s.Actions[0].Method = "TRACE" }, "actions[0].method"},
		{"a relative path", func(s *ToolSnapshot) { s.Actions[0].Path = "v1/models" }, "actions[0].path"},
		{"an empty path", func(s *ToolSnapshot) { s.Actions[0].Path = "" }, "actions[0].path"},
		{"a long path", func(s *ToolSnapshot) { s.Actions[0].Path = "/" + strings.Repeat("a", 512) }, "actions[0].path"},
		{"a dot-dot path segment", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/../models" }, "actions[0].path"},
		{"a dot path segment", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/./models" }, "actions[0].path"},
		{"an empty path segment", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1//models" }, "actions[0].path"},
		{"a trailing slash in a path", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/models/" }, "actions[0].path"},
		{"a percent in a path", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/%2e%2e" }, "actions[0].path"},
		{"a query in a path", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/models?x=1" }, "actions[0].path"},
		{"a backslash in a path", func(s *ToolSnapshot) { s.Actions[0].Path = `/v1\models` }, "actions[0].path"},
		{"an empty template", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/{}" }, "actions[0].path"},
		{"an unclosed template", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/{id" }, "actions[0].path"},
		{"a bad template name", func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/{a-b}" }, "actions[0].path"},
		{"a repeated route", func(s *ToolSnapshot) { s.Actions[1].Method, s.Actions[1].Path = "GET", "/v1/models" }, "actions[1] repeats"},
		{"a long summary", func(s *ToolSnapshot) { s.Actions[0].Summary = strings.Repeat("x", 201) }, "actions[0].summary"},
		{"a control character in a summary", func(s *ToolSnapshot) { s.Actions[0].Summary = "a\nb" }, "actions[0].summary"},
		{"too many inputs", func(s *ToolSnapshot) {
			for i := 0; i < 33; i++ {
				s.Actions[0].Inputs = append(s.Actions[0].Inputs, ToolInput{ID: "i" + strings.Repeat("a", i+1), Name: "n" + strings.Repeat("a", i+1), Type: "string", In: InQuery})
			}
		}, "more than 32 inputs"},
		{"an input without a name", func(s *ToolSnapshot) { s.Actions[1].Inputs[0].Name = "" }, "actions[1].inputs[0]"},
		{"an input without an id", func(s *ToolSnapshot) { s.Actions[1].Inputs[0].ID = "" }, "actions[1].inputs[0]"},
		{"two inputs with one name", func(s *ToolSnapshot) {
			s.Actions[1].Inputs = append(s.Actions[1].Inputs, ToolInput{ID: "i_other", Name: "model", Type: "string", In: InBody})
		}, "actions[1].inputs[1]"},
		{"an unknown input type", func(s *ToolSnapshot) { s.Actions[1].Inputs[0].Type = "date" }, "actions[1].inputs[0].type"},
		{"a long input description", func(s *ToolSnapshot) { s.Actions[1].Inputs[0].Description = strings.Repeat("x", 201) }, "actions[1].inputs[0].description"},
		{"no slot", func(s *ToolSnapshot) { s.Slots = nil }, "slots"},
		{"too many slots", func(s *ToolSnapshot) {
			for i := 0; i < 8; i++ {
				s.Slots = append(s.Slots, KeySlot{ID: "s" + strings.Repeat("a", i+1), Name: "n" + strings.Repeat("a", i+1), Location: "header", Field: "X-K" + strings.Repeat("a", i+1)})
			}
		}, "slots"},
		{"a slot without an id", func(s *ToolSnapshot) { s.Slots[0].ID = "" }, "slots[0]"},
		{"a slot without a name", func(s *ToolSnapshot) { s.Slots[0].Name = "" }, "slots[0]"},
		{"two slots with one name", func(s *ToolSnapshot) {
			s.Slots = append(s.Slots, KeySlot{ID: "s_other", Name: "api_key", Location: "header", Field: "X-Other"})
		}, "slots[1]"},
		{"two slots with one id", func(s *ToolSnapshot) {
			s.Slots = append(s.Slots, KeySlot{ID: "s_key", Name: "other", Location: "header", Field: "X-Other"})
		}, "slots[1]"},
		{"a query slot", func(s *ToolSnapshot) { s.Slots[0].Location = "query" }, "slots[0].location"},
		{"a body slot", func(s *ToolSnapshot) { s.Slots[0].Location = "body" }, "slots[0].location"},
		{"a header name with a space", func(s *ToolSnapshot) { s.Slots[0].Field = "X Key" }, "slots[0].field"},
		{"a header name with a colon", func(s *ToolSnapshot) { s.Slots[0].Field = "X-Key:" }, "slots[0].field"},
		{"no header name", func(s *ToolSnapshot) { s.Slots[0].Field = "" }, "slots[0].field"},
		{"a long header name", func(s *ToolSnapshot) { s.Slots[0].Field = strings.Repeat("x", 65) }, "slots[0].field"},
		{"a reserved header", func(s *ToolSnapshot) { s.Slots[0].Field = "Host" }, "sets itself"},
		{"another reserved header", func(s *ToolSnapshot) { s.Slots[0].Field = "COOKIE" }, "sets itself"},
		{"an unknown scheme", func(s *ToolSnapshot) { s.Slots[0].Scheme = "Digest" }, "slots[0].scheme"},
		{"a bad private address", func(s *ToolSnapshot) { s.PrivateAllow = []string{"0.0.0.0/0"} }, "privateAllow"},
	} {
		s := validTool()
		c.edit(&s)
		_, err := ValidateToolSnapshot(s)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.want)
			continue
		}
		if c.want != "privateAllow" && !errors.Is(err, ErrBadTool) {
			t.Errorf("%s: %v is not ErrBadTool", c.name, err)
		}
	}
}

// A secret put in a URL by mistake is refused without being repeated: the
// error names the field only.
func TestValidateToolSnapshotNeverEchoesTheValue(t *testing.T) {
	const canary = "CANARY-TOKEN-5c1d"
	for _, edit := range []func(*ToolSnapshot){
		func(s *ToolSnapshot) { s.BaseURL = "https://user:" + canary + "@llm.example.invalid" },
		func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/v1?token=" + canary },
		func(s *ToolSnapshot) { s.BaseURL = "https://llm.example.invalid/v1#" + canary },
		func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/models?key=" + canary },
		func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/" + canary + "/%00" },
		func(s *ToolSnapshot) { s.Slots[0].Field = canary + " x" },
		func(s *ToolSnapshot) { s.Slots[0].Scheme = canary },
	} {
		s := validTool()
		edit(&s)
		_, err := ValidateToolSnapshot(s)
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("%v", err)
		}
	}
}

// The numeric spellings of an IPv4 address that the sidecar's own vector
// pins (vbcdx-sidecar tests/egress_address_forms.rs, LOOPBACK_FORMS and
// METADATA_FORMS): what it refuses as not a host, Keyhole refuses; what it
// resolves (and then judges by address), Keyhole accepts.
func TestHostFormsMatchTheSidecar(t *testing.T) {
	for _, c := range []struct {
		host     string
		notAHost bool
	}{
		{"2130706433", true}, {"0177.0.0.1", true}, {"0x7f.0.0.1", true}, {"127.1", true},
		{"0x7f000001", false}, {"0x7f.0.0.0x1", false}, {"0177.0.0.0x1", false}, {"127.0x1", false},
		{"2852039166", true}, {"0251.0376.0251.0376", true},
		{"0xa9fea9fe", false}, {"0xa9.0xfe.0xa9.0xfe", false}, {"0251.0376.0251.0xfe", false},
	} {
		s := validTool()
		s.BaseURL = "https://" + c.host
		_, err := ValidateToolSnapshot(s)
		if refused := err != nil; refused != c.notAHost {
			t.Errorf("%s: refused %v, the sidecar refuses %v (%v)", c.host, refused, c.notAHost, err)
		}
	}
	// A canonical dotted quad is an address, not a name: accepted.
	s := validTool()
	s.BaseURL = "https://127.0.0.1:8443"
	if _, err := ValidateToolSnapshot(s); err != nil {
		t.Fatal(err)
	}
}

// Each of the sidecar's 15 reserved headers (its RESERVED list) is refused
// as a slot field, whatever its case; a header just outside the list is
// accepted.
func TestReservedHeadersMatchTheSidecar(t *testing.T) {
	for _, h := range []string{
		"host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"upgrade", "te", "trailer", "expect", "proxy-authorization",
		"proxy-connection", "content-type", "accept", "user-agent", "cookie",
	} {
		for _, spelled := range []string{h, strings.ToUpper(h), strings.ToUpper(h[:1]) + h[1:]} {
			s := validTool()
			s.Slots[0].Field = spelled
			if _, err := ValidateToolSnapshot(s); err == nil || !strings.Contains(err.Error(), "sets itself") {
				t.Errorf("%s: %v", spelled, err)
			}
		}
	}
	for _, ok := range []string{"Authorization", "X-Api-Key", "Accept-Language", "Hosts"} {
		s := validTool()
		s.Slots[0].Field = ok
		if _, err := ValidateToolSnapshot(s); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
