"""定时换场使用模拟学校响应，不访问真实预约服务。"""
import json
import threading
import unittest
from datetime import timedelta
from unittest.mock import Mock, patch

import requests

from gym_helper import scheduler, reservation
from gym_helper.client import GymClient


def response(data=None, code=200, message=''):
    result = Mock(is_redirect=False, status_code=200)
    result.json.return_value = {'code': code, 'message': message, 'data': data}
    return result


class ScheduledReservationTest(unittest.TestCase):
    def setUp(self):
        self.client = GymClient(Mock())
        self.state = {'history': []}
        self.target = reservation.now()
        self.day = (self.target.date() + timedelta(days=1)).isoformat()
        self.cancel = threading.Event()
        self.cancel.wait = Mock(return_value=False)
        self.task = dict(siteId='1', siteName='网球', date=self.day, priority=['19:00', '20:00'],
                         flexible=False, buddyIds=[], pay=False, attemptCount=0,
                         refreshWindowSeconds=30, refreshIntervalSeconds=7, loginLeadSeconds=0,
                         _cancel=self.cancel, _phaseLock=threading.RLock())
        self.success = response({'tradeNo': 'ok'})

    def slots(self, token, spaces=('A', 'B'), captcha=False):
        return response({
            'token': token, 'orderParamView': {'isCaptchaCheck': int(captcha)},
            'spaceTimeInfo': [
                {'id': hour, 'beginTime': f'{hour}:00', 'endTime': f'{hour+1}:00'}
                for hour in (19, 20)
            ],
            'reservationDateSpaceInfo': {self.day: [
                {'id': name, 'spaceName': name, '19': {'reservationStatus': 1},
                 '20': {'reservationStatus': 1}} for name in spaces
            ]},
        })

    def cycle(self, *responses):
        self.client.session.request.side_effect = responses
        with patch.object(scheduler, '_login_client', return_value=self.client), \
             patch.object(scheduler, 'prepare_recognizer'), \
             patch.object(scheduler, 'now', side_effect=lambda: self.target):
            scheduler._cycle(self.state, self.task, self.target)

    def submitted(self):
        result = []
        for request in self.client.session.request.call_args_list:
            if request.args[1].endswith('/order/submit'):
                params = request.kwargs['data']
                slot = json.loads(params['reservationOrderJson'])[0]
                result.append((slot['spaceId'], slot['timeId'], params['token']))
        return result

    def test_rejections_skip_stale_slots_without_waiting(self):
        self.cycle(self.slots('one'), response(code=250, message='该场地已被预约'),
                   self.slots('two'), response(code=400, message='其他失败原因'),
                   self.slots('three'), self.success)
        self.assertEqual(self.submitted(), [('A', '19', 'one'), ('B', '19', 'two'), ('A', '20', 'three')])
        self.cancel.wait.assert_not_called()
        self.assertEqual(self.task['resultStatus'], 'unpaid')
        self.assertIn('其他失败原因', self.state['history'][1]['message'])

    def test_http_conflict_is_a_rejection(self):
        conflict = response(code=409, message='预约冲突')
        conflict.status_code = 409
        conflict.raise_for_status.side_effect = requests.HTTPError(response=conflict)
        self.cycle(self.slots('one'), conflict, self.slots('two'), self.success)
        self.assertEqual(self.submitted(), [('A', '19', 'one'), ('B', '19', 'two')])
        self.cancel.wait.assert_not_called()

    def test_window_expiring_during_rejection_stops_retry(self):
        rejection = response(code=409)
        deadline = self.target + timedelta(seconds=self.task['refreshWindowSeconds'])
        def advance_time():
            self.target = deadline + timedelta(seconds=1)
        rejection.raise_for_status.side_effect = advance_time
        with self.assertRaisesRegex(ValueError, '刷新等待时间已结束'):
            self.cycle(self.slots('one'), rejection)
        self.assertEqual(self.client.session.request.call_count, 2)
        self.cancel.wait.assert_not_called()

    def test_manual_rejection_keeps_message_and_does_not_switch(self):
        self.client.session.request.side_effect = [self.slots('one'), response(code=250, message='预约冲突')]
        quote = reservation.make_quote(self.client, '1', self.day, 'A', 19)
        with self.assertRaisesRegex(ValueError, '预约冲突'):
            reservation.submit(dict(self.state, client=self.client), quote, [])
        self.assertEqual(self.client.session.request.call_count, 2)
        self.assertTrue(quote['used'])

    def test_wait_only_when_priority_exhausted_then_reset(self):
        self.task['priority'] = ['19:00']
        self.cycle(self.slots('one'), response(code=409), self.slots('two', ('A',)),
                   self.slots('three'), self.success)
        self.assertEqual(self.submitted(), [('A', '19', 'one'), ('A', '19', 'three')])
        self.cancel.wait.assert_called_once_with(7)

    def test_flexible_uses_new_availability(self):
        self.task.update(priority=['20:00'], flexible=True)
        self.cycle(self.slots('first'), response(code=409), self.slots('next', ('A',)), self.success)
        self.assertEqual(self.submitted(), [('A', '20', 'first'), ('A', '19', 'next')])
        self.cancel.wait.assert_not_called()

    def test_captcha_failure_moves_on(self):
        with patch.object(reservation, 'reservation_captcha',
                          side_effect=[ValueError('验证码失败'), {'captchaToken': 'new'}]):
            self.cycle(self.slots('one', captcha=True), self.slots('two', captcha=True), self.success)
        self.assertEqual(self.submitted(), [('B', '19', 'two')])
        self.cancel.wait.assert_not_called()

    def test_unknown_submission_stops(self):
        invalid = response()
        invalid.json.side_effect = ValueError('invalid JSON')
        missing = response()
        missing.json.return_value = {}
        for outcome in (requests.Timeout(), invalid, missing, response({})):
            with self.subTest(outcome=outcome):
                self.client.session.reset_mock()
                self.cycle(self.slots('one'), outcome)
                self.assertEqual(self.task['phase'], 'uncertain')
                self.assertEqual(self.submitted(), [('A', '19', 'one')])
                self.cancel.wait.assert_not_called()

    def test_failed_payment_does_not_book_again(self):
        self.task['pay'] = True
        self.cycle(self.slots('one'), self.success, response(code=400, message='支付失败'))
        self.assertEqual(self.task['resultStatus'], 'unpaid')
        self.assertEqual(self.submitted(), [('A', '19', 'one')])

    def test_cancel_during_rejection_stops_next_attempt(self):
        rejection = response(code=409)
        rejection.raise_for_status.side_effect = self.cancel.set
        with self.assertRaises(reservation.PlanCancelled):
            self.cycle(self.slots('one'), rejection)
        self.assertEqual(self.client.session.request.call_count, 2)
        self.cancel.wait.assert_not_called()
