"""本机 Web 服务。每个浏览器持有独立学校会话。"""
import time
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, request, jsonify, session, send_from_directory
import requests
from .auth import login
from .client import GymClient, DateNotOpen
from .reservation import make_quote, submit, pay_order, quote_price
from .scheduler import schedule, cancel_task, public_task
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

    @app.get('/api/day')
    def day():
        s = state()
        from datetime import date
        date.fromisoformat(request.args['date'])
        data=runtime.business(s,lambda c:c.day(request.args['siteId'],request.args['date']))
        return jsonify(data=data)

    @app.post('/api/quote')
    def quote():
        s = state()
        d = request.get_json()
        with s['lock']:
            q = runtime.business(s,lambda c:make_quote(c,d['siteId'],d['date'],d['spaceId'],d['timeId']))
            s['quotes'] = {q['id']:q}
        return jsonify({k:q[k] for k in ['id','minBuddies','buddies','price','captchaRequired']})

    @app.post('/api/captcha')
    def captcha():
        s = state()
        with s['lock']:
            q = s['quotes'].get(request.get_json().get('quoteId'))
            if not q or q['used']:
                raise ValueError('请重新确认预约信息')
            q.pop('captchaVerification',None)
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
            if not q or not q.get('challenge'):
                raise ValueError('请先刷新验证码')
            challenge = q.pop('challenge')
            points = recognize_words(challenge) if d.get('auto') else d.get('points',[])
            q['captchaVerification'] = verify_words(s['client'],challenge,points)
        return jsonify(ok=True)

    @app.post('/api/submit')
    def submit_order():
        s = state()
        d = request.get_json()
        with s['lock']:
            q = s['quotes'].get(d.get('quoteId'))
            if not q:
                raise ValueError('请先重新确认预约信息')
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

    @app.post('/api/tasks')
    def tasks():
        s = state()
        with s['lock']:
            t = schedule(s,request.get_json())
        return jsonify(id=t['id'],task=public_task(t))

    @app.post('/api/tasks/cancel')
    def cancel():
        s = state()
        with s['lock']:
            t = next((t for t in s['tasks'] if t['id']==request.get_json().get('id')),None)
            if not t:
                raise ValueError('未找到预约计划')
            cancel_task(t)
        return jsonify(ok=True)

    @app.get('/api/records')
    def records():
        s = state()
        return jsonify(history=list(s['history']),tasks=[public_task(t) for t in s['tasks']])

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
