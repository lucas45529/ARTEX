package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

// An archived exchange carries the completed answer in addition to the escaped
// user request. Leave room for the history envelope and request identifier.
const studioHistoryBodyLimit = studioTextBodyLimit + studioTextResponseLimit + (4 << 10)

type studioHistoryInput struct {
	RequestID     string `json:"request_id"`
	After         *int64 `json:"after"`
	UserText      string `json:"user_text"`
	AssistantText string `json:"assistant_text"`
	Model         string `json:"model"`
}

func (s *Server) pgStudioTextHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "Invalid conversation ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if r.Method == http.MethodPost {
		if !s.beginConversationOperation(id) {
			writeErr(w, http.StatusConflict, "Conversation is being deleted")
			return
		}
		defer s.endConversationOperation(id)
		var in studioHistoryInput
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, studioHistoryBodyLimit))
		dec.DisallowUnknownFields()
		err := dec.Decode(&in)
		if err == nil {
			err = dec.Decode(new(json.RawMessage))
			if errors.Is(err, io.EOF) {
				err = nil
			} else if err == nil {
				err = errors.New("multiple values")
			}
		}
		if err != nil {
			var oversized *http.MaxBytesError
			if errors.As(err, &oversized) {
				writeErr(w, 413, "Studio text exchange too large")
			} else {
				writeErr(w, 400, "Invalid Studio text exchange")
			}
			return
		}
		reqID, err := uuid.Parse(in.RequestID)
		if err != nil || len(in.RequestID) != 36 || reqID == uuid.Nil || in.After == nil || *in.After < 0 || *in.After%2 != 0 ||
			!studioTextModel(in.Model) || !validStudioHistoryText(in.UserText, studioTextMessageLimit) ||
			!validStudioHistoryText(in.AssistantText, studioTextResponseLimit) {
			writeErr(w, 400, "Invalid Studio text exchange")
			return
		}
		exchange := db.StudioTextExchange{
			RequestID: reqID.String(), After: *in.After, UserText: in.UserText, AssistantText: in.AssistantText, Model: in.Model,
		}
		if exchange.After == 0 {
			exchange.FirstTitle = firstLine(in.UserText, 40)
		}
		err = pg.AppendStudioTextExchange(r.Context(), id, exchange)
		if err != nil {
			writeStudioHistoryError(w, err)
			return
		}
	}
	turns, err := pg.StudioTextHistory(r.Context(), id)
	if err != nil {
		writeStudioHistoryError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"turns": turns})
}

func validStudioHistoryText(text string, limit int) bool {
	return len(text) <= limit && !strings.ContainsRune(text, 0) && strings.TrimSpace(text) != ""
}

func writeStudioHistoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "Conversation not found")
	case errors.Is(err, db.ErrStudioHistoryConflict):
		writeErr(w, 409, "Studio text history changed. Reload the conversation.")
	default:
		writeErr(w, 503, "Studio text history unavailable")
	}
}
