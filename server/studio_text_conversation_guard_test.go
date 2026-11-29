package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

func TestStudioTextAgentChatRejectsResolvedStudioModel(t *testing.T) {
	regular := agent.NewChatAgent(nil, "regular", "", nil, 0)
	id := int64(9)
	s := &Server{m: &Manager{}, profChatAgents: map[int64]*agent.ChatAgent{}}
	for _, model := range []string{"deepseek-studio", "deepseek-studio-1m", "deepseek-studio-turbo", " DEEPSEEK-STUDIO-custom "} {
		studio := agent.NewChatAgent(nil, model, "", nil, 0)
		s.chatAgent = studio
		s.profChatAgents[id] = regular
		if ca, err := s.normalConversationAgent(&db.Conversation{}); ca != nil || !errors.Is(err, errStudioConversation) {
			t.Fatal("resolved global Studio runner accepted")
		}
		if ca, err := s.normalConversationAgent(&db.Conversation{LLMProfileID: &id}); ca != regular || err != nil {
			t.Fatal("regular explicit runner rejected")
		}
		s.chatAgent = regular
		s.profChatAgents[id] = studio
		if ca, err := s.normalConversationAgent(&db.Conversation{LLMProfileID: &id}); ca != nil || !errors.Is(err, errStudioConversation) {
			t.Fatal("explicit Studio runner accepted")
		}
	}
}

func TestStudioTextAgentChatAcceptsResolvedMiMoModel(t *testing.T) {
	id := int64(9)
	s := &Server{m: &Manager{}, profChatAgents: map[int64]*agent.ChatAgent{}}
	for _, model := range []string{"mimo-studio", "mimo-studio-1m", " MIMO-STUDIO-custom "} {
		regular := agent.NewChatAgent(nil, "regular", "", nil, 0)
		studio := agent.NewChatAgent(nil, model, "", nil, 0)
		s.chatAgent = studio
		s.profChatAgents[id] = regular
		if ca, err := s.normalConversationAgent(&db.Conversation{}); ca != studio || err != nil {
			t.Fatalf("resolved global MiMo runner rejected: %v", err)
		}
		if ca, err := s.normalConversationAgent(&db.Conversation{LLMProfileID: &id}); ca != regular || err != nil {
			t.Fatal("regular explicit runner rejected")
		}
		s.chatAgent = regular
		s.profChatAgents[id] = studio
		if ca, err := s.normalConversationAgent(&db.Conversation{LLMProfileID: &id}); ca != studio || err != nil {
			t.Fatalf("explicit MiMo runner rejected: %v", err)
		}
	}
}

func TestStudioTextAgentChatRejectsStudioBeforeProviderCall(t *testing.T) {
	// A nil inner provider would panic immediately if either call reached it.
	ctx := intercept.WithConvID(t.Context(), 42)
	for _, model := range []string{"deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m", " DEEPSEEK-STUDIO-custom "} {
		provider := restrictStudioConversationProvider(model, nil)
		_, _, _, err := provider.Complete(ctx, llm.CompletionRequest{})
		if !errors.Is(err, errStudioConversation) {
			t.Fatal(err)
		}
		events := 0
		for _, err := range provider.Stream(ctx, llm.CompletionRequest{}) {
			events++
			if !errors.Is(err, errStudioConversation) {
				t.Fatal(err)
			}
		}
		if events != 1 {
			t.Fatal(events)
		}
	}
}

func TestStudioTextAgentChatLeavesMiMoProviderUnwrapped(t *testing.T) {
	for _, model := range []string{"mimo-studio", "mimo-studio-1m", " MIMO-STUDIO-custom ", "mimo-studioish", "regular"} {
		if restrictStudioConversationProvider(model, nil) != nil {
			t.Fatalf("%s provider was wrapped", model)
		}
	}
}
