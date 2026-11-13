"""Persistent notification outbox. Delivery retries never rerun a reservation."""
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests

DEFAULTS={'serverchanEnabled':False,'sendKey':'','astrbotEnabled':False,'astrbotUrl':''}
STATUSES={'paid':'预约成功，已确认','unpaid':'订单已创建，待确认','failed':'预约失败，请查看预约助手','unknown':'结果待确认，请到学校平台核对','missed':'错过执行时间'}


def validate_settings(data,previous):
    result={**DEFAULTS,**previous}
    for key in ['serverchanEnabled','astrbotEnabled']:
        if key in data:
            if not isinstance(data[key],bool):raise ValueError('通知开关格式不正确')
            result[key]=data[key]
    for key,clear in [('sendKey','clearSendKey'),('astrbotUrl','clearAstrbotUrl')]:
        if data.get(clear) is True:result[key]=''
        elif str(data.get(key,'')).strip():result[key]=str(data[key]).strip()
    if result['sendKey'] and not re.fullmatch(r'[A-Za-z0-9_-]{8,200}',result['sendKey']):
        raise ValueError('Server 酱 SendKey 格式不正确')
    if result['astrbotUrl']:
        url=urlparse(result['astrbotUrl'])
        if url.scheme not in ('http','https') or not url.hostname or url.username or url.password or url.query or url.fragment or not re.fullmatch(r'.*/api/v1/venue/[a-f0-9]{16}/[A-Za-z0-9_-]{40,}',url.path):
            raise ValueError('请粘贴 AstrBot 插件生成的完整抢场通知 API（/api/v1/venue/…）')
    if result['serverchanEnabled'] and not result['sendKey']:raise ValueError('请填写 Server 酱 SendKey')
    if result['astrbotEnabled'] and not result['astrbotUrl']:raise ValueError('请填写 AstrBot 抢场通道 API')
    return result


def public_settings(settings):
    return {'serverchanEnabled':settings.get('serverchanEnabled',False),'hasSendKey':bool(settings.get('sendKey')),
            'astrbotEnabled':settings.get('astrbotEnabled',False),'hasAstrbotUrl':bool(settings.get('astrbotUrl'))}


def _clean(value,limit=120):
    return ''.join(c for c in str(value or '') if ord(c)>=32 and ord(c)!=127)[:limit]


def plan_event(task):
    status=task.get('resultStatus','failed')
    if status not in STATUSES:status='failed'
    reservation=task.get('reservation') or {}
    return {'version':1,'event_id':f"venue-{task['id']}-{task['runAt']}",'source':'gyms','status':status,
            'finished_at':task.get('finishedAt') or datetime.now(timezone.utc).isoformat(),
            'reservation':{'venue_name':_clean(task.get('venueName')),'site_name':_clean(task.get('siteName')),
                           'date':_clean(task['date'],10),'start_time':_clean(reservation.get('startTime'),5),
                           'end_time':_clean(reservation.get('endTime'),5),'space_name':_clean(reservation.get('spaceName'),80)}}


def event_text(event):
    if event.get('test'):return 'NJU 场馆预约通知连接测试'
    value=event['reservation']
    return '\n'.join(x for x in ['NJU 场馆预约结果',STATUSES.get(event.get('status'),'结果待确认'),
                                 value.get('venue_name'),value.get('site_name'),
                                 ' '.join(x for x in [value.get('date'),value.get('start_time'),value.get('end_time'),value.get('space_name')] if x)] if x)


def queue_event(state,event,channel=None):
    settings=state['settings']
    destinations=[]
    if settings.get('serverchanEnabled') and (channel in (None,'serverchan')):destinations.append(('serverchan',settings['sendKey']))
    if settings.get('astrbotEnabled') and (channel in (None,'astrbot')):destinations.append(('astrbot',settings['astrbotUrl']))
    if channel and not destinations:raise ValueError('请先保存并开启该通知方式')
    with state['_notifyLock']:
        for name,destination in destinations:
            key=event['event_id']+':'+name
            seen=state.setdefault('notificationEvents',[r['id'] for r in state['deliveries']])
            if key in seen:continue
            seen.append(key)
            state['deliveries'].insert(0,{'id':key,'channel':name,'event':event,'_destination':destination,
                                         'status':'pending','attempts':0,'nextAt':time.time(),'error':'','updatedAt':time.time()})
        # Keep unsent records; trim only old finished delivery rows.
        done=0
        kept=[]
        for row in state['deliveries']:
            if row['status'] in ('sent','failed'):
                done+=1
                if done>100:continue
            kept.append(row)
        state['deliveries'][:]=kept
    state['_persist']()


def queue_plan(state,task):
    if task.get('resultStatus') in STATUSES:queue_event(state,plan_event(task))


def queue_record(state,entry):
    task={'id':entry['id']+'-'+entry['status'],'runAt':entry['at'],'date':entry.get('reservationDate',''),
          'siteName':entry.get('siteName',''),'venueName':entry.get('venueName',''),
          'resultStatus':entry['status'],'finishedAt':entry['at'],'reservation':entry}
    if task['resultStatus'] in STATUSES:queue_event(state,plan_event(task))


def queue_test(state,channel):
    event={'version':1,'event_id':'venue-test-'+secrets.token_hex(12),'source':'gyms','test':True}
    queue_event(state,event,channel)


def public_deliveries(state):
    return [{k:row[k] for k in ['id','channel','status','attempts','error','updatedAt']} for row in list(state['deliveries'])[:30]]


def retry_delivery(state,delivery_id):
    with state['_notifyLock']:
        row=next((r for r in state['deliveries'] if r['id']==delivery_id),None)
        if row is None or row['status']!='failed':raise ValueError('只有发送失败的通知可以重试')
        row['_destination']=state['settings'].get('sendKey' if row['channel']=='serverchan' else 'astrbotUrl','')
        if not row['_destination']:raise ValueError('请先保存通知地址或密钥')
        row.update(status='pending',attempts=0,nextAt=time.time(),error='')
    state['_persist']()


def deliver_one(state,transport=None):
    transport=transport or requests.post
    with state['_notifyLock']:
        settings=state['settings']
        row=next((r for r in state['deliveries'] if r['status']=='pending' and r['nextAt']<=time.time() and settings.get('serverchanEnabled' if r['channel']=='serverchan' else 'astrbotEnabled')),None)
        if row is None:return
        if not settings.get('serverchanEnabled' if row['channel']=='serverchan' else 'astrbotEnabled'):return
        row.update(status='sending',attempts=row['attempts']+1,updatedAt=time.time())
    state['_persist']()
    terminal=False
    try:
        if row['channel']=='serverchan':
            response=transport('https://sctapi.ftqq.com/'+row['_destination']+'.send',data={'title':'南京大学场馆预约','desp':event_text(row['event'])},timeout=8,allow_redirects=False)
            success=response.status_code==200 and response.json().get('code')==0
        else:
            response=transport(row['_destination'],json=row['event'],timeout=8,allow_redirects=False)
            success=response.status_code in (200,202) and response.json().get('accepted') is True
        terminal=300<=response.status_code<500 and response.status_code!=429
    except (requests.RequestException,ValueError):
        success=False
    with state['_notifyLock']:
        row.update(status='sent' if success else 'failed' if terminal or row['attempts']>=3 else 'pending',
                   error='' if success else '通知未提交，请检查通道地址、启用状态和网络',
                   nextAt=time.time()+10*row['attempts'],updatedAt=time.time())
    state['_persist']()


class NotificationWorker:
    def __init__(self,states):self.states=states;self.stop=threading.Event()
    def start(self):threading.Thread(target=self.run,daemon=True,name='notification-outbox').start()
    def run(self):
        while not self.stop.is_set():
            for state in list(self.states.values()):
                if self.stop.is_set():return
                try:deliver_one(state)
                except Exception:pass
            self.stop.wait(1)
