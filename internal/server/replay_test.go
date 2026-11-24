package server

import (
	"context"
	"errors"
	"testing"

	"github.com/VBCDX/keyhole/internal/assertion"
	"github.com/VBCDX/keyhole/internal/store/storetest"
)

// StoreReplay answers a jti it already holds as assertion.ErrReplayed, and
// passes a store error on as itself (the verifier refuses it as
// ErrReplayStore), never as a replay.
func TestStoreReplayMapsTheStoresAnswers(t *testing.T) {
	storetest.Run(t, func(t *testing.T, b storetest.Backend) {
		ctx := context.Background()
		st := storetest.Open(t, b)
		r := StoreReplay(st)
		if err := r.Remember(ctx, "req_sr", 1_800_000_065, 1_800_000_000); err != nil {
			t.Fatal(err)
		}
		if err := r.Remember(ctx, "req_sr", 1_800_000_065, 1_800_000_001); !errors.Is(err, assertion.ErrReplayed) {
			t.Fatalf("a held jti = %v, want assertion.ErrReplayed", err)
		}
		without(t, rawDB(t, b), "assertion_jtis", func() {
			err := r.Remember(ctx, "req_sr2", 1_800_000_065, 1_800_000_000)
			if err == nil || errors.Is(err, assertion.ErrReplayed) {
				t.Fatalf("a failed store = %v, want its error (not a replay)", err)
			}
		})
	})
}
