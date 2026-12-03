package llmpool

import (
	"context"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestStableShardRouting(t *testing.T) {
	t.Setenv(shardingEnv, "1")
	members := []*Member{{ID: 1, Name: "a", Rank: 1}, {ID: 2, Name: "b", Rank: 2}, {ID: 3, Name: "c", Rank: 3}}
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
		t.Fatalf("sharding did not spread independent intents: %v", seen)
	}
}

func TestShardRequiresOptIn(t *testing.T) {
	t.Setenv(shardingEnv, "0")
	if key := ShardKeyFrom(WithShard(context.Background(), "x")); key != "" {
		t.Fatalf("sharding enabled without opt-in: %q", key)
	}
}
