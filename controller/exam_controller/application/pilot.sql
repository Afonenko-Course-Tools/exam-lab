-- Только наблюдение. Поддержан один общий Exam с одной индивидуальной работой.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '3s';
SET LOCAL TIME ZONE 'UTC';
WITH rules AS (
    SELECT * FROM assessment_access_control_rules WHERE assessment_id=2
), access AS (
    SELECT ci.short_name, a.tid, ci.publishing_start_date AS start_at,
           ci.publishing_end_date AS end_at, ci.self_enrollment_enabled_before_date AS enroll_end,
           base.date_control_release_date AS released, base.date_control_due_date AS due,
           ci.uuid::text || '/' || a.uuid::text || '/' || base.id::text AS revision
    FROM course_instances ci JOIN courses c ON c.id=ci.course_id
    JOIN assessments a ON a.course_instance_id=ci.id
    JOIN rules base ON base.target_type='none' AND base.number=0
    WHERE ci.id=2 AND ci.short_name='physical-50513' AND a.id=2 AND a.tid='finish-proof'
      AND ci.deleted_at IS NULL AND a.deleted_at IS NULL AND c.deleted_at IS NULL
      AND c.sync_errors IS NULL AND a.sync_errors IS NULL AND ci.sync_errors IS NULL
      AND ci.modern_publishing AND a.modern_access_control AND a.type='Exam'
      AND NOT a.team_work AND NOT a.multiple_instance AND NOT a.auto_close
      AND ci.self_enrollment_enabled AND NOT ci.self_enrollment_use_enrollment_code
      AND NOT ci.self_enrollment_restrict_to_institution AND ci.enrollment_limit IS NULL
      AND c.course_instance_enrollment_limit IS NULL AND c.yearly_enrollment_limit IS NULL
      AND base.date_control_due_overridden AND base.date_control_due_credit>0
      AND NOT EXISTS (SELECT FROM rules r WHERE
        r.date_control_password IS NOT NULL OR r.date_control_duration_minutes IS NOT NULL
        OR r.date_control_after_last_deadline_allow_submissions
        OR (r.id<>base.id AND (r.target_type<>'enrollment' OR r.date_control_due_overridden
            OR r.date_control_due_date IS NOT NULL OR r.date_control_release_date>base.date_control_release_date)))
      AND NOT EXISTS (SELECT FROM assessment_access_control_early_deadlines d JOIN rules r ON d.assessment_access_control_rule_id=r.id)
      AND NOT EXISTS (SELECT FROM assessment_access_control_late_deadlines d JOIN rules r ON d.assessment_access_control_rule_id=r.id)
      AND NOT EXISTS (SELECT FROM assessment_access_control_prairietest_exams d JOIN rules r ON d.assessment_access_control_rule_id=r.id)
      AND NOT EXISTS (SELECT FROM enrollments WHERE course_instance_id=2 AND (status<>'joined' OR user_id IS NULL))
      AND NOT EXISTS (SELECT FROM assessment_instances WHERE assessment_id=2 AND
          (user_id IS NULL OR team_id IS NOT NULL OR date_limit IS NOT NULL))
), people AS (
    SELECT u.uid, e.id IS NOT NULL AS joined, count(ai.id) AS attempts,
           bool_or(ai.open) IS TRUE AS resume
    FROM users u LEFT JOIN enrollments e ON e.course_instance_id=2 AND e.user_id=u.id
    LEFT JOIN assessment_instances ai ON ai.user_id=u.id AND ai.assessment_id=2
    WHERE e.id IS NOT NULL OR ai.id IS NOT NULL
    GROUP BY u.uid,e.id
)
SELECT json_build_object('observed',now(),'policy',access,'people',coalesce((SELECT json_agg(people) FROM people),'[]'))
FROM access;
ROLLBACK;
