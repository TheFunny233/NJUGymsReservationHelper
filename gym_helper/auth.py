"""纯 HTTP CAS 登录。凭证仅留进程内，不记录密码或 Cookie。"""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
import requests
from .captcha import cas_slider
from .crypto import encrypt_password

AUTH = 'https://authserver.nju.edu.cn/authserver'
SERVICE = 'https://ggtypt.nju.edu.cn/venue-server/sso/manageLogin'


class Inputs(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.values = {}
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'input':
            self.values[attrs.get('id') or attrs.get('name')] = attrs.get('value','')
            if attrs.get('name'):
                self.values[attrs['name']] = attrs.get('value','')


def new_session():
    s = requests.Session()
    s.headers.update({'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36','Accept-Language':'zh-CN,zh;q=0.9'})
    return s


def follow(session, url):
    for _ in range(15):
        if urlparse(url).hostname not in {'ggtypt.nju.edu.cn','authserver.nju.edu.cn'}:
            raise ValueError('认证跳转到了未知站点，已停止')
        r = session.get(url,allow_redirects=False,timeout=20)
        r.raise_for_status()
        r.encoding = 'utf-8'
        if r.is_redirect:
            url = urljoin(url,r.headers['Location'])
        else:
            return r
    raise ValueError('认证跳转次数过多')


def login(username, password, session=None):
    if not username:
        raise ValueError('请填写学号')
    session = session or new_session()
    page = follow(session, SERVICE)
    if urlparse(page.url).hostname == 'authserver.nju.edu.cn':
        if not password:
            raise ValueError('统一认证会话已过期，请重新登录后再执行计划')
        inputs = Inputs(page.text).values
        salt = inputs.get('pwdEncryptSalt')
        if not salt:
            raise ValueError('统一认证页面缺少加密参数，请更新登录适配')
        check = session.get(AUTH+'/checkNeedCaptcha.htl',params={'username':username},headers={'Referer':page.url,'X-Requested-With':'XMLHttpRequest'},timeout=20)
        check.raise_for_status()
        if check.json().get('isNeed') is not False:
            cas_slider(session, AUTH, page.url)
        form = {k:inputs.get(k,'') for k in ['lt','execution','rmShown']}
        form.update(username=username,password=encrypt_password(password,salt),captcha='',_eventId='submit',cllt='userNameLogin',dllt='generalLogin')
        result = session.post(page.url,data=form,headers={'Referer':page.url,'Origin':'https://authserver.nju.edu.cn'},allow_redirects=False,timeout=20)
        if not result.is_redirect:
            errors = re.findall(r'id=["\']showErrorTip["\'][^>]*>(.*?)</',result.text,re.S)
            error = next((re.sub('<[^>]*>','',x).strip() for x in errors if re.sub('<[^>]*>','',x).strip()),'统一认证未通过，请核对账号密码或二次认证要求')
            raise ValueError(error[:160])
        result.raise_for_status()
        page = follow(session,urljoin(page.url,result.headers['Location']))
    if urlparse(page.url).hostname != 'ggtypt.nju.edu.cn':
        raise ValueError('登录后仍停留在统一认证，请检查账号状态')
    return session, page
