-- The original validated check admitted a subset of these IDs. NOT VALID
-- avoids rescanning existing rows and still checks every future insert/update.
DO $studio_models$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'conversation_studio_text_exchanges'::regclass
          AND conname = 'conversation_studio_text_exchanges_model_check'
    ) THEN
        ALTER TABLE conversation_studio_text_exchanges
            ADD CONSTRAINT studio_text_model_ids CHECK (model IN ('deepseek-studio', 'deepseek-studio-turbo', 'deepseek-studio-1m', 'mimo-studio', 'mimo-studio-1m')) NOT VALID,
            DROP CONSTRAINT conversation_studio_text_exchanges_model_check;
    END IF;
END
$studio_models$;
