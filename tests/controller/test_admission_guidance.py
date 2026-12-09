"""Подсказки допуска не предлагают новый LTI-запуск после общего конца."""
from unittest import TestCase
from exam_tui.presentation.places import place_guidance

class AdmissionGuidanceTest(TestCase):
    def row(self, **fields):
        return dict(connection='fresh', reportReason=None, examId='exam-a', reportStatus='source-applied',
                    assignedMode='exam', alert=None, sessionIdentityStatus=None, submitted=False,
                    machineReady=True, guestReady=False, guestState='absent', canSubmitAfterExit=False,
                    admissionsOpen=False, **fields)

    def test_deadline_closes_absent_and_unverified_guest(self):
        for state in ('absent','present'):
            row=self.row()
            row['guestState']=state
            self.assertEqual('Допуск закрыт', place_guidance(row,'exam-a',brief=True)[0])

    def test_verified_guest_keeps_work_without_new_launch_offer(self):
        row=self.row(sessionStudentSource='lti',sessionStudent='Студент Moodle')
        row.update(guestState='present',guestReady=True)
        self.assertEqual('Работа продолжается', place_guidance(row,'exam-a',brief=True)[0])
        row.update(admissionsOpen=True,guestState='absent',guestReady=False)
        self.assertEqual('Можно входить', place_guidance(row,'exam-a',brief=True)[0])
