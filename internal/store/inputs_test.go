package store

import (
	"strings"
	"testing"
)

// A new version says where every input goes, and it must agree with the
// path: each placeholder is exactly one path input's name, a body goes
// only with POST, PUT or PATCH, and a path value is one scalar segment.
func TestInputLocationsAreChecked(t *testing.T) {
	withPath := func(s *ToolSnapshot) {
		s.Actions[0].Path = "/v1/models/{model_id}"
		s.Actions[0].Inputs = []ToolInput{{ID: "i_mid", Name: "model_id", Type: "string", In: InPath}}
	}
	for name, c := range map[string]struct {
		edit func(*ToolSnapshot)
		want string
	}{
		"no in":         {func(s *ToolSnapshot) { s.Actions[1].Inputs[0].In = "" }, "in must be path, query or body"},
		"an unknown in": {func(s *ToolSnapshot) { s.Actions[1].Inputs[0].In = "header" }, "in must be path, query or body"},
		"a body on GET": {func(s *ToolSnapshot) {
			s.Actions[0].Inputs = []ToolInput{{ID: "i_b", Name: "b", Type: "string", In: InBody}}
		}, "only POST, PUT and PATCH"},
		"a placeholder with no path input": {func(s *ToolSnapshot) { s.Actions[0].Path = "/v1/models/{model_id}" }, "no input named model_id"},
		"a placeholder named for the id, not the name": {func(s *ToolSnapshot) {
			withPath(s)
			s.Actions[0].Path = "/v1/models/{i_mid}"
		}, "no input named i_mid"},
		"a path input with no placeholder": {func(s *ToolSnapshot) {
			withPath(s)
			s.Actions[0].Path = "/v1/models"
		}, "its path has no {model_id}"},
		"two stray path inputs: the first in input order is named": {func(s *ToolSnapshot) {
			s.Actions[0].Inputs = []ToolInput{{ID: "i_z", Name: "zeta", Type: "string", In: InPath}, {ID: "i_a", Name: "alpha", Type: "string", In: InPath}}
		}, "the path input zeta, but"},
		"a path input that isn't a scalar": {func(s *ToolSnapshot) {
			withPath(s)
			s.Actions[0].Inputs[0].Type = "object"
		}, "string, integer or number"},
		"a boolean path input": {func(s *ToolSnapshot) { withPath(s); s.Actions[0].Inputs[0].Type = "boolean" }, "string, integer or number"},
		"an array path input":  {func(s *ToolSnapshot) { withPath(s); s.Actions[0].Inputs[0].Type = "array" }, "string, integer or number"},
		"a body on DELETE": {func(s *ToolSnapshot) {
			s.Actions[0].Method = "DELETE"
			s.Actions[0].Inputs = []ToolInput{{ID: "i_b", Name: "b", Type: "string", In: InBody}}
		}, "only POST, PUT and PATCH"},
		"a query input named like a placeholder": {func(s *ToolSnapshot) {
			s.Actions[0].Path = "/v1/models/{model_id}"
			s.Actions[0].Inputs = []ToolInput{{ID: "i_mid", Name: "model_id", Type: "string", In: InQuery}}
		}, "no input named model_id"},
		"a POST's body input named like a placeholder": {func(s *ToolSnapshot) {
			s.Actions[1].Path = "/v1/chat/{model}"
		}, "no input named model"},
		"a placeholder in another case than its name": {func(s *ToolSnapshot) {
			withPath(s)
			s.Actions[0].Path = "/v1/models/{Model_id}"
		}, "no input named Model_id"},
	} {
		s := validTool()
		c.edit(&s)
		if _, err := ValidateToolSnapshot(s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	for name, edit := range map[string]func(*ToolSnapshot){
		"a path input":             withPath,
		"an integer path input":    func(s *ToolSnapshot) { withPath(s); s.Actions[0].Inputs[0].Type = "integer" },
		"a number path input":      func(s *ToolSnapshot) { withPath(s); s.Actions[0].Inputs[0].Type = "number" },
		"a placeholder used twice": func(s *ToolSnapshot) { withPath(s); s.Actions[0].Path = "/v1/{model_id}/models/{model_id}" },
		"a query input on GET": func(s *ToolSnapshot) {
			s.Actions[0].Inputs = []ToolInput{{ID: "i_q", Name: "q", Type: "string", In: InQuery}}
		},
		"a query input on POST": func(s *ToolSnapshot) { s.Actions[1].Inputs[0].In = InQuery },
		"a body input on PUT":   func(s *ToolSnapshot) { s.Actions[1].Method = "PUT" },
		"a body input on PATCH": func(s *ToolSnapshot) { s.Actions[1].Method = "PATCH" },
		"two placeholders, in order": func(s *ToolSnapshot) {
			s.Actions[0].Path = "/v1/{org}/models/{model_id}"
			s.Actions[0].Inputs = []ToolInput{{ID: "i_m", Name: "model_id", Type: "string", In: InPath}, {ID: "i_o", Name: "org", Type: "string", In: InPath}}
		},
	} {
		s := validTool()
		edit(&s)
		if _, err := ValidateToolSnapshot(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A version stored before inputs had a location gets one inferred: the
// path for an input a placeholder names, else the query on GET and DELETE
// and the body otherwise. A placeholder no input is named for (an old
// upper-case one) stays unfilled; the sidecar refuses such a call.
func TestEffectiveInInfersForOldVersions(t *testing.T) {
	get := ToolAction{Method: "GET", Path: "/v1/charges/{id}"}
	post := ToolAction{Method: "POST", Path: "/repos/{OWNER}/issues"}
	del := ToolAction{Method: "DELETE", Path: "/v1/x"}
	for name, c := range map[string]struct {
		a        ToolAction
		in       ToolInput
		want     string
		inferred bool
	}{
		"stated":                        {get, ToolInput{Name: "id", In: InQuery}, InQuery, false},
		"a placeholder's name":          {get, ToolInput{Name: "id"}, InPath, true},
		"GET, not a placeholder":        {get, ToolInput{Name: "limit"}, InQuery, true},
		"DELETE":                        {del, ToolInput{Name: "force"}, InQuery, true},
		"POST, not a placeholder":       {post, ToolInput{Name: "title"}, InBody, true},
		"PUT":                           {ToolAction{Method: "PUT", Path: "/x"}, ToolInput{Name: "v"}, InBody, true},
		"PATCH":                         {ToolAction{Method: "PATCH", Path: "/x"}, ToolInput{Name: "v"}, InBody, true},
		"a stored value that isn't one": {get, ToolInput{Name: "limit", In: "header"}, InQuery, true},
		"a bad stored value on a placeholder's name": {get, ToolInput{Name: "id", In: "header"}, InPath, true},
		"a stored value in another case":             {get, ToolInput{Name: "limit", In: "Query"}, InQuery, true},
		"an upper-case placeholder":                  {post, ToolInput{Name: "owner"}, InBody, true},
	} {
		where, inferred := EffectiveIn(c.a, c.in)
		if where != c.want || inferred != c.inferred {
			t.Errorf("%s: %s %v, want %s %v", name, where, inferred, c.want, c.inferred)
		}
	}
	if got := placeholders("/a/{x}/b/{Y}"); len(got) != 2 || got[0] != "x" || got[1] != "Y" {
		t.Fatalf("placeholders = %q", got)
	}
}

// The stray-path-input error names the first stray in input order every
// time. Eight strays fill one map group: a map-range order would start at
// the first of them only about 1 run in 8 (measured: 0.128 over 20000 runs
// on Go 1.27; with two strays it was 0.873, which is why two weren't
// enough), so a return to map order passes all 20 runs with odds of about
// 0.128^20, near 1e-18. Reverse alphabetical names also catch a sort.
func TestTheFirstStrayPathInputIsNamed(t *testing.T) {
	var strays []ToolInput
	for _, n := range []string{"h", "g", "f", "e", "d", "c", "b", "a"} {
		strays = append(strays, ToolInput{ID: "i_" + n, Name: n, Type: "string", In: InPath})
	}
	for i := 0; i < 20; i++ {
		s := validTool()
		s.Actions[0].Inputs = strays
		if _, err := ValidateToolSnapshot(s); err == nil || !strings.Contains(err.Error(), "the path input h, but") {
			t.Fatalf("run %d: %v", i, err)
		}
	}
}
