import unittest
from unittest.mock import Mock, patch

from gym_helper import captcha


class ReservationCaptchaTest(unittest.TestCase):
    def test_verifies_immediately_after_recognition(self):
        client = Mock()
        with patch.object(captcha, 'new_word_challenge') as challenge, \
             patch.object(captcha, 'recognize_words') as recognize, \
             patch.object(captcha, 'verify_words') as verify, \
             patch.object(captcha.time, 'sleep') as sleep:
            result = captcha.reservation_captcha(client)
            recognize.assert_called_once_with(challenge.return_value)
            verify.assert_called_once_with(client, challenge.return_value, recognize.return_value)
            self.assertIs(result, verify.return_value)
            sleep.assert_not_called()

    def test_rejection_still_stops_after_three_attempts(self):
        with patch.object(captcha, 'new_word_challenge') as challenge, \
             patch.object(captcha, 'recognize_words'), \
             patch.object(captcha, 'verify_words', side_effect=ValueError) as verify, \
             patch.object(captcha.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, '自动点选未通过'):
                captcha.reservation_captcha(Mock())
            self.assertEqual(challenge.call_count, 3)
            self.assertEqual(verify.call_count, 3)
            sleep.assert_not_called()
