"""提前登录、准点刷新及可取消的预约计划。所有时间均为北京时间。"""
import re
import secrets
import threading
from datetime import datetime, date, timedelta
import requests
from .reservation import now, CST, auto_reserve, record, NoAvailableSlots, SlotUnavailable, SlotAttemptFailed, PlanCancelled
from .notifications import queue_plan
from .auth import login
from .client import GymClient, DateNotOpen
from .captcha import prepare_recognizer

ACTIVE_PHASES = {'pending_login','logging_in','preparing','waiting_open','refreshing','captcha','submitting'}


def _number(data, key, default, lower, upper):
    try:
        value = float(data.get(key,default))
    except (ValueError,TypeError):
        raise ValueError('登录提前量和刷新参数必须是数字') from None
    if not lower <= value <= upper:
        raise ValueError(f'{key} 需在 {lower}–{upper} 之间')
    return value


def _wait_until(target, cancel):
    while not cancel.is_set():
        remaining = (target-now()).total_seconds()
        if remaining <= 0:
            return True
        cancel.wait(min(remaining,30))
    return False


def _stage(task, phase, message):
    with task['_phaseLock']:
        if task['_cancel'].is_set():
            raise PlanCancelled('计划已取消')
        task.update(phase=phase,status=message)
        if task.get('_persist'):task['_persist']()


def _login_client(state, task):
    _stage(task,'logging_in','正在登录')
    with state['lock']:
        password = state.get('_password')
        username = state['username']
    if not password:
        raise ValueError('缺少自动登录凭证，请重新登录后创建计划')
    school = None
    try:
        school, page = login(username,password)
        client = GymClient(school)
        client.authenticate(page)
    except Exception:
        if school is not None:
            school.close()
        raise
    finally:
        password = None
    task['loggedInAt'] = now().isoformat(timespec='seconds')
    return client


def _cycle(state, task, target):
    cancel = task['_cancel']
    task.pop('reservation',None)
    deadline = target+timedelta(seconds=task['refreshWindowSeconds'])
    if not _wait_until(target-timedelta(seconds=task['loginLeadSeconds']),cancel):
        raise PlanCancelled('计划已取消')
    if now() > deadline:
        raise ValueError('已错过执行时间，请检查电脑是否休眠')
    client = None
    try:
        # Each plan has its own session so manual queries cannot replace its tokens.
        for attempt in range(2):
            try:
                client = _login_client(state,task)
                break
            except requests.RequestException:
                if attempt or cancel.wait(2):
                    raise
        _stage(task,'preparing','登录成功，准备验证码识别')
        prepare_recognizer()
        _stage(task,'waiting_open','登录完成，等待开放')
        record(state,f"{task['siteName']} · 已提前登录，等待 {target.strftime('%m-%d %H:%M:%S')}",'info')
        if not _wait_until(target,cancel):
            raise PlanCancelled('计划已取消')
        job_state = {'client':client,'history':state['history'],'_persist':state.get('_persist')}
        last_error = '学校尚未开放或没有符合条件的场次'
        renewed = False
        excluded = set()
        while not cancel.is_set() and now() <= deadline:
            task['attemptCount'] += 1
            _stage(task,'refreshing',f"正在刷新场地 · 第 {task['attemptCount']} 次")
            try:
                result = auto_reserve(job_state, task, cancelled=cancel, excluded=excluded,
                                      stage=lambda phase, message: _stage(task, phase, message))
                task['lastMessage'] = ''
                task['finishedAt'] = now().isoformat(timespec='seconds')
                task['resultStatus'] = result['status']
                task['reservation'] = {k:result.get(k,'') for k in ['startTime','endTime','spaceName']}
                phase = 'uncertain' if result['status']=='unknown' else 'completed'
                _stage(task,phase,result['message'])
                return result['message']
            except (DateNotOpen,NoAvailableSlots,SlotUnavailable) as error:
                last_error = str(error)
            except requests.RequestException:
                last_error = '连接学校服务失败，等待重试'
            except ValueError as error:
                failed_slot = isinstance(error, SlotAttemptFailed)
                if failed_slot:
                    excluded.add(error.slot)
                    last_error = str(error)
                    task['lastMessage'] = last_error
                    _stage(task, 'refreshing', '预约未完成，正在查找下一场')
                if not renewed and any(word in str(error) for word in ['登录','认证','会话']):
                    new_client = _login_client(state,task)
                    client.session.close()
                    client = new_client
                    job_state['client'] = client
                    renewed = True
                    continue
                if failed_slot:
                    continue
                raise
            excluded.clear()
            task['lastMessage'] = last_error
            delay = min(task['refreshIntervalSeconds'],max(0,(deadline-now()).total_seconds()))
            if cancel.wait(delay):
                raise PlanCancelled('计划已取消')
        if cancel.is_set():
            raise PlanCancelled('计划已取消')
        raise ValueError('刷新等待时间已结束：'+last_error)
    finally:
        if client is not None:
            client.session.close()


def _run_task(state, task, target, date_offset):
    cancel = task['_cancel']
    while not cancel.is_set():
        try:
            message = _cycle(state,task,target)
        except PlanCancelled:
            task.update(phase='cancelled',status='已取消')
            if task.get('_persist'):task['_persist']()
            return
        except Exception as error:
            if cancel.is_set():
                task.update(phase='cancelled',status='已取消')
                if task.get('_persist'):task['_persist']()
                return
            reason = str(error) if isinstance(error,ValueError) else '连接学校服务失败'
            message = '执行失败：'+reason
            task.update(phase='failed',status=message,resultStatus='failed',finishedAt=now().isoformat(timespec='seconds'))
            record(state,f"{task['siteName']} · {message}")
        task['lastResult'] = message
        if task.get('_persist'):task['_persist']()
        try:
            queue_plan(state,task)
        except Exception:
            record(state,'预约结果已保存，通知暂未入队')
        if not task['daily'] or cancel.is_set():
            return
        target += timedelta(days=1)
        while target <= now():
            target += timedelta(days=1)
        task.update(runAt=target.isoformat(timespec='seconds'),
                    loginAt=(target-timedelta(seconds=task['loginLeadSeconds'])).isoformat(timespec='seconds'),
                    date=(target.date()+timedelta(days=date_offset)).isoformat(),
                    phase='pending_login',status='等待提前登录',attemptCount=0,lastMessage='')
        if task.get('_persist'):task['_persist']()


def public_task(task):
    with task['_phaseLock']:
        result = {k:v for k,v in task.items() if not k.startswith('_')}
        result['canCancel'] = task['phase'] in ACTIVE_PHASES and task['phase']!='submitting'
        result['canRestore'] = (task['phase'] == 'cancelled'
                                and (task['daily'] or datetime.fromisoformat(task['runAt']) > now()))
        return result


def cancel_task(task, force=False):
    with task['_phaseLock']:
        if task['phase']=='submitting' and not force:
            raise ValueError('订单正在提交，请等待结果后查看记录')
        if task['phase'] not in ACTIVE_PHASES:
            if force:
                task['_cancel'].set()
                return
            raise ValueError('计划已结束')
        task['_cancel'].set()
        if task['phase']!='submitting':
            task.update(phase='cancelled',status='已取消')
        if task.get('_persist'):task['_persist']()


def cancel_tasks(state):
    state['_password'] = None
    for task in state['tasks']:
        cancel_task(task,force=True)


def manage_task(state, task_id, action):
    """串行处理同一账号的计划操作。"""
    with state['lock']:
        task = next((t for t in state['tasks'] if t['id'] == task_id), None)
        if not task:
            raise ValueError('未找到预约计划，请刷新列表')
        with task['_phaseLock']:
            if action == 'cancel':
                cancel_task(task)
                return
            if action == 'restore':
                if task['phase'] != 'cancelled':
                    raise ValueError('只能恢复已取消的计划')
                target = datetime.fromisoformat(task['runAt'])
                current = now()
                if target <= current and not task['daily']:
                    raise ValueError('原放场时间已过，请重新创建计划')
                day = date.fromisoformat(task['date'])
                while target <= current:
                    target += timedelta(days=1)
                    day += timedelta(days=1)
                schedule(state, dict(task, runAt=target.isoformat(), date=day.isoformat()), replace=task)
                return
            if action != 'delete':
                raise ValueError('未知计划操作')
            if task['phase'] == 'submitting':
                raise ValueError('订单正在提交，请等待结果后再删除计划')
            task['_cancel'].set()
            state['tasks'].remove(task)
            if state.get('_persist'):
                state['_persist']()


def schedule(state, data, *, replace=None):
    try:
        target = datetime.fromisoformat(str(data['runAt']))
        target = target.replace(tzinfo=CST) if target.tzinfo is None else target.astimezone(CST)
        day = date.fromisoformat(str(data['date']))
    except (KeyError,ValueError,TypeError):
        raise ValueError('请填写有效的预约日期和执行时间') from None
    if target <= now():
        raise ValueError('执行时间需晚于当前北京时间')
    if day < target.date():
        raise ValueError('预约日期不能早于执行日期')
    if not state.get('_password'):
        raise ValueError('自动登录需要凭证，请重新登录账号后创建计划')
    site_id = str(data.get('siteId',''))
    sites = (state.get('venues') or {}).get('venueSiteInfo',{})
    site = next((s for group in sites.values() for s in group if str(s['id'])==site_id),None)
    if site is None:
        raise ValueError('请选择当前账号可用的运动项目')
    raw_priority = data.get('priority') or []
    if isinstance(raw_priority,str):
        raw_priority = re.split(r'[,，;；\s]+',raw_priority)
    if not isinstance(raw_priority,list) or len(raw_priority)>24:
        raise ValueError('优先时段格式不正确')
    priority = []
    for value in raw_priority:
        try:
            parsed = datetime.strptime(str(value).strip(),'%H:%M').strftime('%H:%M')
        except ValueError:
            raise ValueError('优先时段请使用 HH:MM 格式，例如 19:00,20:00') from None
        if parsed not in priority:
            priority.append(parsed)
    flexible = data.get('flexible') is True
    if not priority and not flexible:
        raise ValueError('请指定优先时段或开启灵活选择')
    buddies = data.get('buddyIds') or []
    if not isinstance(buddies,list) or len(buddies)>30:
        raise ValueError('同伴 ID 格式不正确')
    if sum(t['phase'] in ACTIVE_PHASES for t in state['tasks'])>=10:
        raise ValueError('最多同时保留 10 个执行中的计划')
    lead = _number(data,'loginLeadSeconds',120,0,3600)
    window = _number(data,'refreshWindowSeconds',30,5,300)
    interval = _number(data,'refreshIntervalSeconds',2,1,30)
    task = {'id':secrets.token_urlsafe(12),'siteId':site_id,'siteName':site.get('siteName',site_id),
            'venueName':site.get('venueName',''),'date':day.isoformat(),'runAt':target.isoformat(timespec='seconds'),
            'loginAt':(target-timedelta(seconds=lead)).isoformat(timespec='seconds'),
            'loginLeadSeconds':lead,'refreshWindowSeconds':window,'refreshIntervalSeconds':interval,
            'priority':priority,'buddyIds':list(dict.fromkeys(str(b).strip() for b in buddies if str(b).strip())),
            'flexible':flexible,'pay':data.get('pay') is True,'daily':data.get('daily') is True,
            'phase':'pending_login','status':'等待提前登录','attemptCount':0,'lastMessage':'',
            '_cancel':threading.Event(),'_phaseLock':threading.RLock(),'_persist':state.get('_persist')}
    if replace is None:
        state['tasks'].append(task)
    else:
        # 复用计划 ID 和列表位置，保留旧线程的取消信号。
        task.update(id=replace['id'], status='已恢复，等待提前登录')
        if replace.get('lastResult'):
            task['lastResult'] = replace['lastResult']
        state['tasks'][state['tasks'].index(replace)] = task
    if task.get('_persist'):task['_persist']()
    threading.Thread(target=_run_task,args=(state,task,target,(day-target.date()).days),daemon=True,name='reservation-plan').start()
    return task


def restore_task(state,saved,start=True):
    # 旧版已删除的计划不再加载，启动时保存的快照会移除这些记录。
    if saved.get('deletedAt'):
        return None
    task={k:v for k,v in saved.items() if not k.startswith('_') and k!='canCancel'}
    task.update(_cancel=threading.Event(),_phaseLock=threading.RLock(),_persist=state.get('_persist'))
    state['tasks'].append(task)
    target=datetime.fromisoformat(task['runAt'])
    target=target.replace(tzinfo=CST) if target.tzinfo is None else target.astimezone(CST)
    offset=(date.fromisoformat(task['date'])-target.date()).days
    if task['phase']=='submitting':
        task.update(phase='uncertain',status='重启前订单正在提交，请到学校平台核对结果',resultStatus='unknown',finishedAt=now().isoformat(timespec='seconds'))
        record(state,task['status'],'unknown')
    terminal=task['phase'] not in ACTIVE_PHASES
    if terminal and task['phase']!='cancelled':queue_plan(state,task)
    if task['phase']=='cancelled':return task
    if terminal:
        if not task.get('daily'):return task
        target+=timedelta(days=1)
        while target<=now():target+=timedelta(days=1)
    elif now()>target+timedelta(seconds=task['refreshWindowSeconds']):
        task.update(phase='missed',status='程序未运行，已错过本次预约',resultStatus='missed',finishedAt=now().isoformat(timespec='seconds'))
        record(state,task['status'])
        queue_plan(state,task)
        if not task.get('daily'):return task
        while target<=now():target+=timedelta(days=1)
    task.update(runAt=target.isoformat(timespec='seconds'),date=(target.date()+timedelta(days=offset)).isoformat(),
                loginAt=(target-timedelta(seconds=task['loginLeadSeconds'])).isoformat(timespec='seconds'),
                phase='pending_login',status='已恢复，等待提前登录',attemptCount=0,lastMessage='')
    if task.get('_persist'):task['_persist']()
    if start:
        threading.Thread(target=_run_task,args=(state,task,target,offset),daemon=True,name='restored-reservation-plan').start()
    else:
        task['_resume']=(target,offset)
    return task
