import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from gym_helper.reservation import CST
from gym_helper.web import create_app


class TodayOnlyTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        app = create_app(directory.name, start_background=False)
        app.testing = True
        self.client = app.test_client()
        runtime = app.extensions['gym_runtime']
        self.addCleanup(runtime.close)
        self.state = runtime._state('demo', 'fake')
        runtime.states[self.state['id']] = self.state
        with self.client.session_transaction() as session:
            session['id'] = self.state['id']
        self.midnight = datetime(2030, 1, 1, tzinfo=CST)
        clock = patch('gym_helper.web.now', return_value=self.midnight)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        day = patch.object(self.state['client'], 'day')
        self.day = day.start()
        self.addCleanup(day.stop)

    def test_only_returns_todays_spaces(self):
        self.day.return_value = {'reservationDateSpaceInfo': {
            '2029-12-31': [{'id': 1}], '2030-01-01': [{'id': 2}], '2030-01-02': [{'id': 3}]}}
        response = self.client.get('/api/day?siteId=7&date=2030-01-01')
        self.day.assert_called_once_with('7', '2030-01-01')
        self.assertEqual(response.json['data']['reservationDateSpaceInfo'], {'2030-01-01': [{'id': 2}]})

    def test_other_dates_rejected_before_query_or_quote(self):
        for date in ('2029-12-31', '2030-01-02'):
            self.assertEqual(self.client.get('/api/day?siteId=7&date=' + date).status_code, 400)
            response = self.client.post('/api/quote', json={'date': date, 'siteId': '7', 'spaceId': '1', 'timeId': '2'})
            self.assertEqual(response.status_code, 400)
        self.day.assert_not_called()

    def test_midnight_invalidates_previous_quote(self):
        self.state['quotes']['q'] = {'params': {'reservationDate': '2030-01-01'}}
        self.clock.return_value = self.midnight + timedelta(days=1)
        with patch('gym_helper.web.submit') as submit:
            self.assertEqual(self.client.post('/api/submit', json={'quoteId': 'q'}).status_code, 400)
            submit.assert_not_called()
