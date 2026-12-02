package db

import (
	"database/sql"
	"encoding/json"
)

// SetTaskOriginConversation links a task to the chat conversation whose
// orchestration agent created it. convID <= 0 writes nothing.
func (d *DB) SetTaskOriginConversation(taskID, convID int64) error {
	if taskID <= 0 || convID <= 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE tasks SET origin_conversation_id=$2 WHERE id=$1`, taskID, convID)
	return err
}

// TaskOriginConversation returns the conversation a task was created from, 0
// when it has none (created another way, or the conversation was deleted).
func (d *DB) TaskOriginConversation(taskID int64) (int64, error) {
	var id sql.NullInt64
	err := d.QueryRow(`SELECT origin_conversation_id FROM tasks WHERE id=$1`, taskID).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id.Int64, err
}

// ConversationTaskIDs returns the alive tasks created from a conversation that
// have not reached a terminal status, oldest first.
func (d *DB) ConversationTaskIDs(convID int64) ([]int64, error) {
	if convID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT id FROM tasks
WHERE origin_conversation_id=$1 AND deleted_at IS NULL AND status NOT IN ('done','failed','timeout')
ORDER BY id`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// PausedIntentCountsAll returns, per exploration, how many of its intents are
// paused. Explorations without a paused intent are absent.
func (d *DB) PausedIntentCountsAll() (map[int64]int, error) {
	rows, err := d.Query(`SELECT exploration_id, COUNT(*) FROM exploration_nodes
WHERE kind='intent' AND state='paused' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var eid int64
		var n int
		if err := rows.Scan(&eid, &n); err != nil {
			return nil, err
		}
		out[eid] = n
	}
	return out, rows.Err()
}

// LastTaskError returns the newest task-level error line of this exploration (an
// error activity outside any intent, e.g. a failed goal decomposition), "" when
// there is none.
func (s *ExplorationStore) LastTaskError() (string, error) {
	var summary sql.NullString
	err := s.db.QueryRow(`SELECT summary FROM activity
WHERE exploration_id=$1 AND node_id IS NULL AND is_error
ORDER BY id DESC LIMIT 1`, s.expID).Scan(&summary)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return summary.String, err
}

// IntentStateCounts returns how many intents of this exploration are in each
// state (states without an intent are absent).
func (s *ExplorationStore) IntentStateCounts() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT state, COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' GROUP BY state`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// ReplaceTaskText rewrites the description and goal of a task in the three places
// creation wrote them: the task row, its exploration and the origin fact of the
// exploration graph. It is for the moment between creation and start, when
// nothing has read the text yet (spawn_task rewrites the paths of files it handed
// to the task).
func (d *DB) ReplaceTaskText(taskID int64, description, goal string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET description=$1, goal=$2 WHERE id=$3`, description, goal, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE explorations SET description=$1, goal=$2 WHERE id=$3`, description, goal, expID); err != nil {
		return err
	}
	origin, _ := json.Marshal(map[string]any{
		"summary":     "Task origin: " + description + "; Goal: " + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`UPDATE exploration_nodes SET payload=$1 WHERE exploration_id=$2 AND kind='fact' AND state='origin'`, string(origin), expID); err != nil {
		return err
	}
	return tx.Commit()
}
