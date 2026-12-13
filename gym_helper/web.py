"""本机 Web 服务。每个浏览器持有独立学校会话。"""
import time
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, request, jsonify, session, send_from_directory
import requests
from .auth import login
from .client import GymClient, DateNotOpen
from .cancellation import cancel_reservation
from .reservation import make_quote, submit, pay_order, quote_price, reservation_buddies, now
from .scheduler import schedule, manage_task, public_task
from .runtime import Runtime
from .notifications import validate_settings, public_settings, public_deliveries, queue_test, retry_delivery, queue_record
from .captcha import new_word_challenge, verify_words, recognize_words

ROOT = Path(__file__).resolve().parent.parent


def create_app(data_dir=None,start_background=True):
    app = Flask(__name__,static_folder=str(ROOT/'web'),static_url_path='/static')
    runtime=Runtime(data_dir,start=start_background)
    app.secret_key = runtime.store.session_secret
    app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',PERMANENT_SESSION_LIFETIME=31536000,MAX_CONTENT_LENGTH=32768)
    states = runtime.states
    app.extensions['gym_runtime'] = runtime
    app.extensions['gym_states'] = states

    @app.before_request
    def guard():
        if request.method == 'POST':
            origin = request.headers.get('Origin')
            if origin and urlparse(origin).netloc != request.host:
                return jsonify(error='请从本地助手页面操作'),403
            if not request.is_json:
                return jsonify(error='请求格式不正确'),415

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        return response

    def state():
        key = session.get('id')
        if key not in states:
            raise ValueError('请先登录统一身份认证')
        value = states[key]
        value['seen'] = time.time()
        return value

    @app.errorhandler(ValueError)
    def bad(error):
        return jsonify(error=str(error)),400

    @app.errorhandler(DateNotOpen)
    def date_not_open(error):
        return jsonify(error=str(error),code='DATE_NOT_OPEN',calendar=error.calendar,schoolMessage=error.school_message),400

    @app.errorhandler(requests.RequestException)
    def network(error):
        return jsonify(error='连接学校服务失败，请检查网络后重试'),502

    @app.get('/')
    def index():
        return send_from_directory(ROOT/'web','index.html')

    @app.get('/api/status')
    def status():
        s = states.get(session.get('id'))
        return jsonify(loggedIn=bool(s),username=s['username'] if s else None)

    @app.post('/api/login')
    def sign_in():
        data = request.get_json()
        username = str(data.get('username','')).strip()
        school, page = login(username,str(data.get('password','')))
        client = GymClient(school)
        client.authenticate(page)
        account=runtime.upsert(username,str(data.get('password','')),client)
        key=account['id']
        session.clear()
        session.permanent=True
        session['id']=key
        try:
            states[key]['venues'] = client.venues()
            runtime.save()
            return jsonify(loggedIn=True,username=username,businessReady=True)
        except (ValueError,requests.RequestException):
            return jsonify(loggedIn=True,username=username,businessReady=False,message='统一认证已完成，体育平台凭证仍需适配')

    @app.post('/api/logout')
    def sign_out():
        session.clear()
        return jsonify(ok=True)

    @app.get('/api/venues')
    def venues():
        s = state()
        data=runtime.business(s,lambda c:c.venues())
        s['venues']=data
        runtime.save()
        return jsonify(data=data)

    def manual_date(value):
        today = now().date().isoformat()
        if value != today:
            raise ValueError('手动预约仅限北京时间当天，请刷新时段')
        return today

    @app.get('/api/day')
    def day():
        s = state()
        today = manual_date(request.args.get('date'))
        data = runtime.business(s, lambda c: c.day(request.args['siteId'], today))
        spaces = data.get('reservationDateSpaceInfo') or {}
        return jsonify(data=dict(data, reservationDateSpaceInfo={today: spaces.get(today, [])}))

    @app.get('/api/buddies')
    def buddies():
        s = state()
        site_id = request.args.get('siteId','')
        if not site_id.isascii() or not site_id.isdecimal():
            raise ValueError('请先选择运动项目')
        # Before opening, the school blocks day/info but not the account roster.
        current = now()
        data = {}
        if current.hour >= 8:
            try:
                data = runtime.business(s, lambda client: client.day(site_id, current.date().isoformat()))
            except (ValueError, requests.RequestException):
                pass
        people = reservation_buddies(data)
        if (data.get('orderParamView') or {}).get('buddyList') is None:
            people['buddies'] = runtime.business(s, lambda client: client.buddies())
        people['limitsKnown'] = bool(data.get('siteParam'))
        people['buddies'] = [
            {'id': str(b['id']), 'name': str(b['name'])}
            for b in people['buddies'] if b.get('id') is not None and b.get('name')
        ]
        people['times'] = [
            {'beginTime': str(t['beginTime']), 'endTime': str(t.get('endTime') or '')}
            for t in (data.get('spaceTimeInfo') or []) if t.get('beginTime')
        ]
        return jsonify(people)

    @app.post('/api/buddies')
    def add_buddy():
        s = state()
        data = request.get_json()
        uid = data.get('userUid')
        name = data.get('checkName')
        if not isinstance(uid, str) or not 1 <= len(uid.strip()) <= 64 or len(uid.split()) != 1:
            raise ValueError('请填写同伴的学工号或注册手机号')
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64:
            raise ValueError('请填写同伴姓名')
        with s['lock']:
            # Refresh expired sessions on a read, never replay the add request.
            rule = runtime.business(s, lambda client: client.request('GET', '/api/sys_sets/key/addBuddyCheck'))
            params = {'buddyType': 1, 'userUid': uid.strip()}
            if str((rule or {}).get('sysVal')) == '1':
                params['checkName'] = name.strip()
            try:
                s['client'].request('POST', '/api/buddies', params)
            except requests.RequestException:
                return jsonify(error='添加结果待确认，请先刷新名单核对'), 502
        return jsonify(ok=True)

    @app.post('/api/quote')
    def quote():
        s = state()
        d = request.get_json()
        with s['lock']:
            today = manual_date(d.get('date'))
            q = runtime.business(s,lambda c:make_quote(c,d['siteId'],today,d['spaceId'],d['timeId']))
            s['quotes'] = {q['id']:q}
        return jsonify({k:q[k] for k in ['id','minBuddies','buddies','price','captchaRequired']})

    @app.post('/api/captcha')
    def captcha():
        s = state()
        with s['lock']:
            q = s['quotes'].get(request.get_json().get('quoteId'))
            if not q or q['used']:
                raise ValueError('请重新确认预约信息')
            q.pop('captchaProof',None)
            q.pop('challenge',None)
            challenge = new_word_challenge(s['client'])
            q['challenge'] = challenge
        return jsonify(image=challenge['originalImageBase64'],words=challenge['wordList'])

    @app.post('/api/quote/price')
    def price():
        s = state()
        d = request.get_json()
        q = s['quotes'].get(d.get('quoteId'))
        if not q:
            raise ValueError('请重新确认预约信息')
        return jsonify(price=quote_price(q,[str(x) for x in d.get('buddyIds',[])]))

    @app.post('/api/captcha/verify')
    def captcha_verify():
        s = state()
        d = request.get_json()
        with s['lock']:
            q = s['quotes'].get(d.get('quoteId'))
            if not q or q['used'] or not q.get('challenge'):
                raise ValueError('请先刷新验证码')
            challenge = q.pop('challenge')
            points = recognize_words(challenge) if d.get('auto') else d.get('points',[])
            q['captchaProof'] = verify_words(s['client'],challenge,points)
        return jsonify(ok=True)

    @app.post('/api/submit')
    def submit_order():
        s = state()
        d = request.get_json()
        with s['lock']:
            q = s['quotes'].get(d.get('quoteId'))
            if not q:
                raise ValueError('请先重新确认预约信息')
            manual_date(q['params']['reservationDate'])
            try:
                result = submit(s,q,d.get('buddyIds',[]),d.get('pay') is True)
            except ValueError:
                failed=next((r for r in s['history'] if r.get('quoteId')==q['id'] and r['status']=='failed'),None)
                if failed:queue_record(s,failed)
                raise
            queue_record(s,result)
        return jsonify(message=result['message'],status=result['status'])

    @app.post('/api/pay')
    def pay():
        s = state()
        with s['lock']:
            entry = next((x for x in s['history'] if x['id']==request.get_json().get('recordId')),None)
            if not entry:
                raise ValueError('未找到当前账号的订单记录')
            result = pay_order(s,entry)
            queue_record(s,result)
        return jsonify(message=result['message'])

    @app.post('/api/orders/cancel-preview')
    @app.post('/api/orders/cancel')
    def cancel_order():
        s = state()
        data = request.get_json()
        confirmation = None
        if request.path == '/api/orders/cancel':
            confirmation = data.get('confirmation')
            if not confirmation:
                raise ValueError('请先核对要取消的预约')
        with s['lock']:
            return jsonify(cancel_reservation(runtime, s, data.get('recordId'), confirmation))

    @app.post('/api/tasks')
    def tasks():
        s = state()
        with s['lock']:
            t = schedule(s,request.get_json())
        return jsonify(id=t['id'],task=public_task(t))

    @app.post('/api/tasks/<action>')
    def task_action(action):
        manage_task(state(), request.get_json().get('id'), action)
        return jsonify(ok=True)

    @app.get('/api/records')
    def records():
        s = state()
        return jsonify(history=list(s['history']), tasks=[public_task(t) for t in list(s['tasks'])])

    @app.get('/api/settings')
    def settings():
        s=state()
        return jsonify(settings=public_settings(s['settings']),account={'username':s['username'],'saved':True},
                       protection=runtime.store.protection,deliveries=public_deliveries(s))

    @app.post('/api/settings')
    def save_settings():
        s=state()
        with s['lock']:
            s['settings']=validate_settings(request.get_json(),s['settings'])
            runtime.save()
        return jsonify(settings=public_settings(s['settings']))

    @app.post('/api/settings/test')
    def test_notification():
        s=state()
        channel=request.get_json().get('channel')
        if channel not in ('serverchan','astrbot'):raise ValueError('请选择有效的通知方式')
        queue_test(s,channel)
        return jsonify(ok=True,message='测试通知已加入发送队列')

    @app.post('/api/settings/retry')
    def retry_notification():
        s=state()
        retry_delivery(s,str(request.get_json().get('id','')))
        return jsonify(ok=True)

    @app.post('/api/account/forget')
    def forget_account():
        s=state()
        runtime.forget(s)
        session.clear()
        return jsonify(ok=True)

    return app
