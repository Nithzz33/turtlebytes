ALTER TABLE peoplecore.assessment_questions ALTER COLUMN choices_json DROP DEFAULT;
ALTER TABLE peoplecore.assessment_questions ALTER COLUMN choices_json TYPE text USING choices_json::text;
ALTER TABLE peoplecore.assessment_questions ALTER COLUMN choices_json SET DEFAULT '[]';
