package db

// LiveTaskIDs returns the ids of every task that is not deleted.
func (d *DB) LiveTaskIDs() ([]int64, error) {
	return d.idColumn(`SELECT id FROM tasks WHERE deleted_at IS NULL`)
}

// ConversationIDs returns the ids of every chat conversation.
func (d *DB) ConversationIDs() ([]int64, error) {
	return d.idColumn(`SELECT id FROM conversations`)
}

func (d *DB) idColumn(query string) ([]int64, error) {
	rows, err := d.Query(query)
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
