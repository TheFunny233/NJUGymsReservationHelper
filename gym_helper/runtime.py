"""Account and scheduler recovery backed by the encrypted store."""
import atexit
import os
import secrets
import threading
import time
from http.cookiejar import Cookie
from pathlib import Path
from .auth import login, new_session
from .client import GymClient, DateNotOpen
from .storage import Store
from .scheduler import restore_task, _run_task, cancel_tasks
from .notifications import DEFAULTS, NotificationWorker

COOKIE_FIELDS=('version','name','value','port','port_specified','domain','domain_specified','domain_initial_dot',
               'path','path_specified','secure','expires','discard','comment','comment_url','rfc2109')


class Runtime:
    def __init__(self,directory=None,start=True):
        root=Path(__file__).resolve().parent.parent
        self.store=Store(directory or os.environ.get('GYM_DATA_DIR') or root/'data')
        self.states={}
        self._restoring=True
        self._closing=False
        document=self.store.load()
        saved_tasks={}
        for saved in document['accounts']:
            state=self._state(saved['username'],saved['password'],saved.get('id'))
            state.update(settings={**DEFAULTS,**saved.get('settings',{})},history=saved.get('history',[]),
                         venues=saved.get('venues',{}),deliveries=saved.get('deliveries',[]),
                         notificationEvents=saved.get('notificationEvents',[r['id'] for r in saved.get('deliveries',[])]))
            for entry in state['history']:
                if entry.get('status')=='paying':entry.update(status='unknown',message='重启前正在支付，请到学校平台核对结果')
            for row in state['deliveries']:
                if row['status']=='sending':row.update(status='pending',nextAt=time.time())
            school=state['client'].session
            for cookie in saved.get('cookies',[]):school.cookies.set_cookie(Cookie(**cookie))
            if saved.get('authToken'):school.headers['cgAuthorization']=saved['authToken']
            state['client'].role=saved.get('role',3)
            self.states[state['id']]=state
            saved_tasks[state['id']]=saved.get('tasks',[])
        for key,tasks in saved_tasks.items():
            for task in tasks:restore_task(self.states[key],task,start=False)
        self._restoring=False
        self.save()
        self.worker=NotificationWorker(self.states)
        if start:
            for state in list(self.states.values()):
                for task in state['tasks']:
                    resume=task.pop('_resume',None)
                    if resume:threading.Thread(target=_run_task,args=(state,task,*resume),daemon=True,name='restored-reservation-plan').start()
            self.worker.start()
        atexit.register(self.close)

    def _state(self,username,password,key=None):
        return {'id':key or secrets.token_urlsafe(32),'username':username,'_password':password,
                'client':GymClient(new_session()),'seen':time.time(),'lock':threading.RLock(),
                'quotes':{},'history':[],'tasks':[],'settings':dict(DEFAULTS),'deliveries':[],'notificationEvents':[],
                '_notifyLock':threading.RLock(),'_persist':self.save}

    def snapshot(self):
        accounts=[]
        for key,state in list(self.states.items()):
            if state.get('_deleted'):continue
            client=state['client']
            cookies=[]
            for cookie in client.session.cookies:
                values={name:getattr(cookie,name) for name in COOKIE_FIELDS}
                values['rest']=dict(cookie._rest)
                cookies.append(values)
            accounts.append({'id':key,'username':state['username'],'password':state['_password'],
                             'cookies':cookies,'authToken':client.session.headers.get('cgAuthorization',''),'role':getattr(client,'role',3),
                             'venues':state.get('venues',{}),'settings':dict(state['settings']),
                             'history':[dict(x) for x in list(state['history'])],
                             'tasks':[{k:v for k,v in task.copy().items() if not k.startswith('_') and k!='canCancel'} for task in list(state['tasks'])],
                             'notificationEvents':list(state['notificationEvents']),
                             'deliveries':[dict(x) for x in list(state['deliveries'])]})
        return {'version':1,'accounts':accounts}

    def save(self):
        if self._restoring or self._closing:return
        self.store.save(self.snapshot)

    def upsert(self,username,password,client):
        state=next((s for s in self.states.values() if s['username']==username),None)
        if state is None:
            state=self._state(username,password)
            self.states[state['id']]=state
        with state['lock']:
            old=state['client']
            state.update(_password=password,client=client,seen=time.time(),quotes={})
            old.session.close()
            self.save()
        return state

    def business(self,state,action):
        with state['lock']:
            try:
                result=action(state['client'])
            except DateNotOpen:
                raise
            except ValueError as error:
                if not any(text in str(error) for text in ['登录','认证','会话']):raise
                school,page=login(state['username'],state['_password'])
                client=GymClient(school)
                client.authenticate(page)
                old=state['client']
                state['client']=client
                old.session.close()
                self.save()
                result=action(client)
            self.save()
            return result

    def forget(self,state):
        with state['lock']:
            state['_deleted']=True
            cancel_tasks(state)
            self.states.pop(state['id'],None)
            self.save()
            state['client'].session.close()

    def close(self):
        if self._closing:return
        try:self.save()
        finally:
            self._closing=True
            if hasattr(self,'worker'):self.worker.stop.set()
            for state in list(self.states.values()):
                for task in state['tasks']:task['_cancel'].set()
                state['client'].session.close()
            self.store.close()
