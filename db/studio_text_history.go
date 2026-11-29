package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrStudioHistoryConflict = errors.New("Studio text history changed")

type StudioTextExchange struct {
	RequestID     string
	After         int64
	UserText      string
	AssistantText string
	FirstTitle    string
	Model         string
}

type StudioHistoryTurn struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Role      string    `json:"role"`
	Text      string    `json:"text"`
	Model     string    `json:"model,omitempty"`
}

// A single statement distinguishes a missing conversation from an empty history,
// and returns a consistent snapshot without consulting the agent activity stream.
func (d *DB) StudioTextHistory(ctx context.Context, id int64) ([]StudioHistoryTurn, error) {
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(e.after_turn, -1), COALESCE(e.user_text,''), COALESCE(e.assistant_text,''), COALESCE(e.model,''), COALESCE(e.created_at,c.created_at)
FROM conversations c LEFT JOIN conversation_studio_text_exchanges e ON e.conversation_id=c.id
WHERE c.id=$1 ORDER BY e.after_turn`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var turns []StudioHistoryTurn
	for rows.Next() {
		var after int64
		var user, assistant, model string
		var created time.Time
		if err := rows.Scan(&after, &user, &assistant, &model, &created); err != nil {
			return nil, err
		}
		if after < 0 {
			return []StudioHistoryTurn{}, rows.Err()
		}
		turns = append(turns,
			StudioHistoryTurn{ID: after + 1, CreatedAt: created.UTC(), Role: "user", Text: user},
			StudioHistoryTurn{ID: after + 2, CreatedAt: created.UTC(), Role: "assistant", Text: assistant, Model: model},
		)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if turns == nil {
		return nil, sql.ErrNoRows
	}
	return turns, nil
}

func (d *DB) AppendStudioTextExchange(ctx context.Context, id int64, e StudioTextExchange) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// All appenders for this conversation take the same lock, including the
	// first append. Deleting the parent also waits for this transaction.
	var locked int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&locked); err != nil {
		return err
	}
	var identical bool
	err = tx.QueryRowContext(ctx, `
SELECT after_turn=$3 AND user_text=$4 AND assistant_text=$5 AND model=$6
FROM conversation_studio_text_exchanges WHERE conversation_id=$1 AND request_id=$2`,
		id, e.RequestID, e.After, e.UserText, e.AssistantText, e.Model).Scan(&identical)
	switch {
	case err == nil:
		if !identical {
			return ErrStudioHistoryConflict
		}
		return tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}

	var after int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(after_turn)+2, 0) FROM conversation_studio_text_exchanges WHERE conversation_id=$1`, id).Scan(&after); err != nil {
		return err
	}
	if e.After != after {
		return ErrStudioHistoryConflict
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO conversation_studio_text_exchanges (conversation_id, after_turn, request_id, user_text, assistant_text, model)
VALUES ($1,$2,$3,$4,$5,$6)`, id, e.After, e.RequestID, e.UserText, e.AssistantText, e.Model); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE conversations
SET updated_at=now(), title=CASE WHEN $2::bigint=0 AND title='' THEN $3 ELSE title END
WHERE id=$1`, id, e.After, e.FirstTitle); err != nil {
		return err
	}
	return tx.Commit()
}
