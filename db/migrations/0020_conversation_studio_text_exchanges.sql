-- Manual Studio text exchanges belong only to the operator's chat window.
CREATE TABLE IF NOT EXISTS conversation_studio_text_exchanges (
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    after_turn BIGINT NOT NULL CHECK (after_turn >= 0 AND after_turn % 2 = 0),
    request_id UUID NOT NULL,
    user_text TEXT NOT NULL CHECK (octet_length(user_text) BETWEEN 1 AND 8388608),
    assistant_text TEXT NOT NULL CHECK (octet_length(assistant_text) BETWEEN 1 AND 2097152),
    model TEXT NOT NULL CHECK (model IN ('deepseek-studio', 'deepseek-studio-turbo', 'deepseek-studio-1m')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (conversation_id, after_turn),
    UNIQUE (conversation_id, request_id)
);

