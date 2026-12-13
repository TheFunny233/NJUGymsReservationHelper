"""Exercise the real task APIs and encrypted storage without school requests."""
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

from gym_helper.reservation import now
from gym_helper.web import create_app


class PlanActionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = directory.name
        self.open_app()
        self.state = self.runtime._state('demo', 'fake')
        self.key = self.state['id']
        self.runtime.states[self.key] = self.state
        self.state['venues'] = {'venueSiteInfo': {'campus': [{'id': '1', 'siteName': '球场'}]}}
        self.state['history'].append({'status': 'paid', 'tradeNo': 'existing'})
        self.use_account()
        thread = patch('gym_helper.scheduler.threading.Thread')
        self.thread = thread.start()
        self.addCleanup(thread.stop)
        self.target = (now() + timedelta(days=1)).replace(microsecond=0)
        response = self.client.post('/api/tasks', json={
            'runAt': self.target.isoformat(), 'date': (self.target.date()+timedelta(days=1)).isoformat(),
            'siteId': '1', 'priority': ['20:00', '19:00'], 'pay': True, 'flexible': True,
            'buddyIds': ['42'], 'loginLeadSeconds': 90, 'refreshIntervalSeconds': 4,
        })
        self.assertEqual(response.status_code, 200)
        self.plan = response.json['task']
        self.thread.reset_mock()

    def open_app(self):
        app = create_app(self.root, start_background=False)
        app.testing = True
        self.client = app.test_client()
        self.runtime = app.extensions['gym_runtime']
        self.addCleanup(self.runtime.close)

    def use_account(self):
        with self.client.session_transaction() as session:
            session['id'] = self.key

    def restart(self):
        self.runtime.close()
        self.open_app()
        self.use_account()
        self.state = self.runtime.states[self.key]

    def action(self, name, expected=200):
        r = self.client.post('/api/tasks/' + name, json={'id': self.plan['id']})
        self.assertEqual(r.status_code, expected, r.json)

    def records(self):
        return self.client.get('/api/records').json

    def test_cancel_resume_isolated_from_old_worker(self):
        old = self.state['tasks'][0]
        self.action('cancel')
        self.assertTrue(self.records()['tasks'][0]['canRestore'])
        self.action('restore')
        self.action('restore', 400)
        self.assertTrue(old['_cancel'].is_set())
        old.update(phase='cancelled')
        active = self.records()['tasks']
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]['phase'], 'pending_login')
        for key in ('id','date','runAt','priority','pay','buddyIds','flexible','loginLeadSeconds','refreshIntervalSeconds'):
            self.assertEqual(active[0][key], self.plan[key])
        self.thread.return_value.start.assert_called_once()
        self.restart()
        self.assertIn('_resume', self.state['tasks'][0])

    def test_delete_stops_and_permanently_removes_plan(self):
        old = self.state['tasks'][0]
        self.action('delete')
        self.assertTrue(old['_cancel'].is_set())
        self.assertEqual(self.state['tasks'], [])
        self.assertEqual(self.runtime.store.load()['accounts'][0]['tasks'], [])
        self.restart()
        self.assertEqual(self.records()['tasks'], [])
        self.assertNotIn('deletedTasks', self.records())
        self.action('restore', 400)
        self.action('undelete', 400)
        self.thread.assert_not_called()
        self.assertEqual(self.records()['history'][0]['tradeNo'], 'existing')

    def test_deleted_legacy_tasks_removed_on_startup(self):
        self.state['tasks'][0].update(deletedAt=now().isoformat(), phase='cancelled', daily=True)
        self.restart()
        self.assertEqual(self.records()['tasks'], [])
        self.assertEqual(self.runtime.store.load()['accounts'][0]['tasks'], [])
        self.thread.assert_not_called()

    def test_cancelled_can_be_deleted_permanently(self):
        self.action('cancel')
        self.action('delete')
        self.action('restore', 400)
        self.restart()
        self.assertEqual(self.records()['tasks'], [])

    def test_submitting_blocked_and_completed_not_replayed(self):
        task = self.state['tasks'][0]
        task['phase'] = 'submitting'
        for action in ('delete', 'cancel', 'restore'):
            self.action(action, 400)
        self.assertFalse(task['_cancel'].is_set())
        task['phase'] = 'completed'
        self.action('delete')
        self.action('restore', 400)
        self.assertEqual(self.records()['tasks'], [])
        self.thread.assert_not_called()

    def test_expired_and_daily_offset(self):
        self.action('cancel')
        with patch('gym_helper.scheduler.now', return_value=self.target + timedelta(hours=1)):
            self.action('restore', 400)
            self.assertFalse(self.records()['tasks'][0]['canRestore'])
            self.state['tasks'][0]['daily'] = True
            self.action('restore')
        task = self.records()['tasks'][0]
        self.assertEqual(task['runAt'], (self.target + timedelta(days=1)).isoformat())
        self.assertEqual(task['date'], (self.target.date() + timedelta(days=2)).isoformat())

    def test_another_account_cannot_act(self):
        other = self.runtime._state('other', 'fake')
        self.runtime.states[other['id']] = other
        self.key = other['id']
        self.use_account()
        for action in ('cancel', 'restore', 'delete'):
            self.action(action, 400)
        self.assertFalse(self.state['tasks'][0]['_cancel'].is_set())
