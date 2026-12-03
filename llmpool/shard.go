package llmpool

import (
	"context"
	"hash/fnv"
	"os"
	"strings"
)

const shardingEnv = "ARTEX_LLM_SHARDING"

type shardKey struct{}

// WithShard attaches an intent's stable routing key. It has no effect unless
// ARTEX_LLM_SHARDING is enabled; the same intent keeps its cache profile.
func WithShard(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, shardKey{}, strings.TrimSpace(key))
}

// ShardKeyFrom returns the key only when sharding is explicitly enabled.
func ShardKeyFrom(ctx context.Context) string {
	if ctx == nil || !envTrue(os.Getenv(shardingEnv)) {
		return ""
	}
	key, _ := ctx.Value(shardKey{}).(string)
	return key
}

func envTrue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

func stableShard(key string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return h.Sum32()
}
