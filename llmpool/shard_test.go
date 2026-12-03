package llmpool

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestStableShardRouting(t *testing.T) {
	t.Setenv(shardingEnv, "1")
	members := []*Member{
		{ID: 1, Name: "a", Rank: 10},
		{ID: 2, Name: "b", Rank: 10},
		{ID: 3, Name: "c", Rank: 10},
	}
	pool := New(members, nil)
	var req llm.CompletionRequest
	firstA := pool.order(WithShard(context.Background(), "intent-A"), req)[0].ID
	for range 20 {
		if got := pool.order(WithShard(context.Background(), "intent-A"), req)[0].ID; got != firstA {
			t.Fatalf("same intent changed profile: %d != %d", got, firstA)
		}
	}
	seen := map[int64]bool{}
	for i := range 60 {
		seen[pool.order(WithShard(context.Background(), fmt.Sprintf("intent-%d", i)), req)[0].ID] = true
	}
	if len(seen) < 2 {
		t.Fatalf("sharding did not spread independent intents within equal-rank tier: %v", seen)
	}
}

func TestWithinRankShardingNeverPromotesLowerRankFallback(t *testing.T) {
	t.Setenv(shardingEnv, "1")
	members := []*Member{
		{ID: 1, Name: "primary-a", Rank: 10},
		{ID: 2, Name: "primary-b", Rank: 10},
		{ID: 3, Name: "fallback-1", Rank: 5},
		{ID: 4, Name: "fallback-2", Rank: 1},
	}
	reg := NewRegistry(nil, nil)
	pool := New(members, reg)
	var req llm.CompletionRequest

	rrBefore := pool.rr.Load()
	primarySeen := map[int64]bool{}
	for i := range 100 {
		ctx := WithShard(context.Background(), fmt.Sprintf("intent-%d", i))
		ord := pool.order(ctx, req)
		if ord[0].Rank != 10 {
			t.Fatalf("sharded intent-%d routed primary to lower-rank member %+v", i, ord[0])
		}
		if ord[len(ord)-1].ID != 4 {
			t.Fatalf("lowest-rank fallback displaced from tail for intent-%d: %+v", i, ord)
		}
		primarySeen[ord[0].ID] = true
		// Every turn of the same intent stays pinned to the exact same sequence.
		ord2 := pool.order(ctx, req)
		for j := range ord {
			if ord[j].ID != ord2[j].ID {
				t.Fatalf("intent-%d order drifted across turns: %+v vs %+v", i, ord, ord2)
			}
		}
	}
	if len(primarySeen) != 2 {
		t.Fatalf("expected sharding across both equal-rank primaries, got %v", primarySeen)
	}
	if pool.rr.Load() != rrBefore {
		t.Fatalf("sharded calls incremented p.rr: before=%d after=%d", rrBefore, pool.rr.Load())
	}

	// Non-sharded calls still round-robin within equal-rank tiers.
	unsharded1 := pool.order(context.Background(), req)[0].ID
	unsharded2 := pool.order(context.Background(), req)[0].ID
	if unsharded1 == unsharded2 {
		t.Fatalf("non-sharded calls did not rotate within equal-rank tier: both %d", unsharded1)
	}
}

func TestWithinRankShardingConcurrentRace(t *testing.T) {
	t.Setenv(shardingEnv, "1")
	members := []*Member{
		{ID: 1, Name: "head", Rank: RankActive},
		{ID: 2, Name: "tier1-a", Rank: 10},
		{ID: 3, Name: "tier1-b", Rank: 10},
		{ID: 4, Name: "tier2", Rank: 5},
	}
	pool := New(members, nil)
	var req llm.CompletionRequest

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := WithShard(context.Background(), fmt.Sprintf("worker-%d", id%4))
			first := pool.order(ctx, req)
			for range 50 {
				got := pool.order(ctx, req)
				if got[0].ID != 1 {
					t.Errorf("head displaced by sharding: %d", got[0].ID)
					return
				}
				if got[1].ID != first[1].ID {
					t.Errorf("worker-%d drifted between %d and %d", id%4, first[1].ID, got[1].ID)
					return
				}
				if got[3].ID != 4 {
					t.Errorf("lower-rank tier2 displaced: %d", got[3].ID)
					return
				}
				// Concurrent unsharded call
				u := pool.order(context.Background(), req)
				if u[0].ID != 1 || u[3].ID != 4 {
					t.Errorf("unsharded call violated rank order: %+v", u)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestShardRequiresOptIn(t *testing.T) {
	t.Setenv(shardingEnv, "0")
	if key := ShardKeyFrom(WithShard(context.Background(), "x")); key != "" {
		t.Fatalf("sharding enabled without opt-in: %q", key)
	}
}
