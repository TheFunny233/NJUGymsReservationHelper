import time
import re
from datetime import date as Date, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse
from .crypto import get_sign

BASE = 'https://ggtypt.nju.edu.cn/venue-server'


class InvalidResponse(ValueError):
    """无法从响应判断请求是否成功。"""


class DateNotOpen(ValueError):
    def __init__(self, message, calendar):
        self.school_message = message
        self.calendar = calendar
        super().__init__(f"所选日期尚未开放，学校当前可预约至 {calendar['availableUntil']}")


def reservation_calendar(query_date, days):
    today = datetime.now(timezone(timedelta(hours=8))).date()
    return {'queryDate':query_date,'advanceDays':days,
            'availableUntil':(today+timedelta(days=days-1)).isoformat() if days else None}


class GymClient:
    def __init__(self, session):
        self.session = session

    def authenticate(self, page):
        oauth = parse_qs(urlparse(page.url).query).get('oauth_token',[''])[0]
        if not oauth:
            raise ValueError('体育平台未返回 oauth_token，请重新登录')
        data = self.request('POST','/api/login',{},extra_headers={'oauth-token':oauth})
        token = (data.get('token') or {}).get('access_token')
        if not token:
            raise ValueError('体育平台未返回业务访问令牌')
        self.session.headers['cgAuthorization'] = token
        roles = data.get('roles') or []
        if roles:
            role = next((r for r in roles if str(r.get('id'))=='3'),roles[0])
            data = self.request('POST','/roleLogin',{'roleid':role['id']})
            token = (data.get('token') or {}).get('access_token')
            if token:
                self.session.headers['cgAuthorization'] = token
        self.role = data.get('role',3)
        return data

    def request(self, method, path, params=None, query=False, extra_headers=None):
        params = params or {}
        stamp = str(int(time.time()*1000))
        headers = {'sign':get_sign(path,params,stamp),'timestamp':stamp,
                   'app-key':'8fceb735082b5a529312040b58ea780b',
                   'Referer':'https://ggtypt.nju.edu.cn/venue/','Origin':'https://ggtypt.nju.edu.cn',
                   'Accept':'application/json, text/plain, */*'}
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        if extra_headers:
            headers.update(extra_headers)
        r = self.session.request(method,BASE+path,headers=headers,
                                 **({'params':params} if method=='GET' or query else {'data':params}),
                                 timeout=25,allow_redirects=False)
        if r.is_redirect:
            target = urlparse(r.headers.get('Location',''))
            raise ValueError(f'体育平台要求重新认证（{r.status_code}，{target.path}）')
        if r.status_code in (400, 401, 403, 409, 422):
            try:
                body = r.json()
            except ValueError:
                body = None
            message = (body.get('message') or body.get('msg')) if isinstance(body, dict) else None
            fallback = f'体育平台拒绝请求（{r.status_code}）'
            if r.status_code in (401, 403):
                fallback += '，请重新登录'
            raise ValueError(str(message or fallback)[:200])
        r.raise_for_status()
        try:
            data = r.json()
        except ValueError:
            raise InvalidResponse('体育平台未返回有效数据，请重新登录') from None
        if not isinstance(data, dict) or data.get('code') in (None, ''):
            raise InvalidResponse('体育平台未返回有效状态码')
        if str(data.get('code')) != '200':
            raise ValueError(str(data.get('message') or data.get('msg') or '体育平台拒绝请求')[:200])
        return data.get('data')

    def venues(self):
        return self.request('GET','/api/reservation/campus/venue/info',{'nocache':str(int(time.time()*1000))})

    def buddies(self):
        people = []
        page = 0
        while True:
            data = self.request('GET', '/api/buddies', {'page': page, 'size': 50})
            rows = data.get('content') or []
            people.extend(rows)
            page += 1
            if not rows or page >= int(data.get('totalPages') or 1):
                return people

    def day(self, site_id, date):
        date = Date.fromisoformat(date).isoformat()
        try:
            data = self.request('GET','/api/reservation/day/info',{'venueSiteId':site_id,'searchDate':date,'hasReserveInfo':1,'nocache':str(int(time.time()*1000))})
        except ValueError as error:
            limit = re.search(r'最多只能查看\s*(\d+)\s*天',str(error))
            if limit and int(limit[1]) > 0:
                raise DateNotOpen(str(error),reservation_calendar(date,int(limit[1]))) from None
            raise
        data['calendar'] = reservation_calendar(date,int(data.get('advanceReservationDays') or 0))
        return data
