package store

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// Every scanner refuses a column of a type it doesn't read, and reads NULL
// as its empty value where the column may be NULL.
func TestScannersRefuseTheWrongType(t *testing.T) {
	var tm time.Time
	var tp *time.Time
	var s string
	var ip *int
	var b bool
	var bp *bool
	var raw json.RawMessage
	var into map[string]any
	for name, c := range map[string]struct {
		scan    func(any) error
		src     any
		wantErr string
	}{
		"at, text":             {at{&tm}.Scan, "x", "timestamp is string"},
		"atOrNil, text":        {atOrNil{&tp}.Scan, "x", "timestamp is string"},
		"text, an integer":     {text{&s}.Scan, int64(1), "text is int64"},
		"intOrNil, text":       {intOrNil{&ip}.Scan, "x", "integer is string"},
		"boolean, text":        {boolean{&b}.Scan, "x", "boolean is string"},
		"rawJSON, an integer":  {rawJSON{&raw}.Scan, int64(1), "json is int64"},
		"jsonInto, an integer": {jsonInto{&into}.Scan, int64(1), "json is int64"},
		"nullBool, text":       {nullBool{&bp}.Scan, "x", "boolean is string"},
	} {
		if err := c.scan(c.src); err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: %v, want %q", name, err, c.wantErr)
		}
	}
	ip, bp = new(int), new(bool)
	if err := (intOrNil{&ip}).Scan(nil); err != nil || ip != nil {
		t.Errorf("intOrNil(NULL) = %v, %v", ip, err)
	}
	if err := (nullBool{&bp}).Scan(nil); err != nil || bp != nil {
		t.Errorf("nullBool(NULL) = %v, %v", bp, err)
	}
	if err := (boolean{&b}).Scan(true); err != nil || !b {
		t.Errorf("boolean(true) = %v, %v", b, err)
	}
	if err := (text{&s}).Scan([]byte("b")); err != nil || s != "b" {
		t.Errorf("text([]byte) = %q, %v", s, err)
	}
	if err := (rawJSON{&raw}).Scan([]byte(`{"a":1}`)); err != nil || string(raw) != `{"a":1}` {
		t.Errorf("rawJSON([]byte) = %s, %v", raw, err)
	}
}

// A migration set that can't be read or is misnamed is refused, and the
// embedded set is checked once, as the program starts.
func TestLoadMigrationsRefusesABadSet(t *testing.T) {
	for name, fsys := range map[string]fstest.MapFS{
		"no migrations directory": {},
		"a misnamed file":         {"migrations/first.sql": {Data: []byte("SELECT 1;")}},
		"a non-numeric version":   {"migrations/abcd_x.sql": {Data: []byte("SELECT 1;")}},
		"an unreadable entry":     {"migrations/0001_x.sql/inner": {Data: []byte("x")}},
	} {
		if ms, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: loaded %+v", name, ms)
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("mustLoadMigrations of a bad set did not stop")
			}
		}()
		mustLoadMigrations(fstest.MapFS{})
	}()
	if len(migrations) == 0 || migrations[0].version != 1 {
		t.Fatalf("the embedded set: %+v", migrations)
	}
}

// A fixture snapshot that isn't JSON at all is refused.
func TestCheckSnapshotRefusesAValueThatIsNotJSON(t *testing.T) {
	if err := checkSnapshot(func() {}); err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("checkSnapshot(a func) = %v", err)
	}
}

// A demo fixture that doesn't parse stops the program; a Go value no JSON
// decoder makes is refused, not inserted.
func TestFixtureInternals(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Error("mustParseFixture of bad data did not stop")
			}
		}()
		mustParseFixture([]byte("{"))
	}()
	if v, err := fixtureValue(json.Number("1.5"), time.Now()); err != nil || v != 1.5 {
		t.Fatalf("fixtureValue(1.5) = %v, %v (a float is not truncated)", v, err)
	}
	if _, err := fixtureValue(int8(1), time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported value int8") {
		t.Fatalf("fixtureValue(int8) = %v", err)
	}
}

func TestNonNilIsNeverNil(t *testing.T) {
	if got := nonNil(nil); got == nil || len(got) != 0 {
		t.Fatalf("nonNil(nil) = %#v", got)
	}
}
