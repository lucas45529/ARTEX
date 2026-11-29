package server

import (
	"context"
	"errors"
	"iter"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

var errStudioConversation = errors.New("This Studio model is available only in Studio Text. Select it there to send the message.")

// An unrecognized model in either reserved family must not fall through to an agent.
func studioConversationModel(model string) bool {
	name := strings.ToLower(strings.TrimSpace(model))
	return name == "deepseek-studio" || strings.HasPrefix(name, "deepseek-studio-") ||
		name == "mimo-studio" || strings.HasPrefix(name, "mimo-studio-")
}

// Use the actual runner for both admission and execution, including the
// global runner chosen when a conversation has no usable profile binding.
func (s *Server) normalConversationAgent(c *db.Conversation) (*agent.ChatAgent, error) {
	ca := s.resolveChatAgent(c)
	if ca != nil && studioConversationModel(ca.Model()) {
		return nil, errStudioConversation
	}
	return ca, nil
}

// A pool may choose a different concrete provider after admission. Only these
// reserved Studio families reject conversation runs before invoking their transport.
func restrictStudioConversationProvider(model string, p llm.Provider) llm.Provider {
	if studioConversationModel(model) {
		return studioConversationProvider{p}
	}
	return p
}

type studioConversationProvider struct{ inner llm.Provider }

func (p studioConversationProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if intercept.ConvIDFromContext(ctx) > 0 {
		return llm.Message{}, "", llm.Usage{}, errStudioConversation
	}
	return p.inner.Complete(ctx, req)
}

func (p studioConversationProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if intercept.ConvIDFromContext(ctx) > 0 {
		return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, errStudioConversation) }
	}
	return p.inner.Stream(ctx, req)
}
