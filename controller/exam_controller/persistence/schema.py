"""Схемы SQLite; миграции находятся в storage."""

from exam_controller.resources import read_resource


CAMPAIGN_SCHEMA = read_resource("persistence/sql/campaign_schema.sql")


READINESS_SCHEMA = read_resource("persistence/sql/readiness_schema.sql")


SCHEMA = (
    read_resource("persistence/sql/devices.sql") + READINESS_SCHEMA + CAMPAIGN_SCHEMA
)


DIAGNOSTIC_ENROLLMENT_SCHEMA = read_resource(
    "persistence/sql/diagnostic_enrollment_schema.sql"
)
