import unittest
from exam_controller.contracts.validation import enrollment_client_allowed


class EnrollmentNetworkTest(unittest.TestCase):
    def test_only_one_canonical_ipv4_in_ten_network(self):
        for address in ('10.0.0.0', '10.0.0.1', '10.135.2.76', '10.255.255.255'):
            with self.subTest(address=address):
                self.assertTrue(enrollment_client_allowed([address]))
        for values in ([], ['10.0.0.1', '10.0.0.1'], ['10.0.0.1, 10.0.0.2'],
                       ['9.255.255.255'], ['11.0.0.0'], ['192.168.1.1'], ['127.0.0.1'],
                       ['::1'], ['::ffff:10.0.0.1'], ['10.01.2.3'], [' 10.0.0.1'], ['10.0.0.1 '],
                       ['10.0.0.1/8'], ['invalid']):
            with self.subTest(values=values):
                self.assertFalse(enrollment_client_allowed(values))
