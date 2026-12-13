"""CAS 与预约平台各自的滑块协议；图片定位复用签到项目算法。"""
import base64
import io
import json
import random
import time
import uuid
import threading
from PIL import Image
from .crypto import encrypt_password, encrypt_ecb


def locate_gap(background, piece):
    bg = Image.open(io.BytesIO(background)).convert('L')
    fg = Image.open(io.BytesIO(piece)).convert('RGBA')
    alpha = fg.getchannel('A')
    box = alpha.point(lambda n: 255 if n > 20 else 0).getbbox()
    if not box:
        raise ValueError('验证码拼图为空')
    left, top, right, bottom = box
    if bottom > bg.height or right-left > bg.width:
        raise ValueError('验证码图片尺寸不匹配')
    def opaque(x, y):
        return 0 <= x < fg.width and 0 <= y < fg.height and alpha.getpixel((x, y)) > 20
    edges = [(x-left, y) for y in range(top, bottom) for x in range(left, right)
             if opaque(x, y) and any(not opaque(x+dx, y+dy) for dx, dy in [(-1,0),(1,0),(0,-1),(0,1)])]
    if not edges:
        raise ValueError('无法定位验证码轮廓')
    def gray(x,y):
        return bg.getpixel((max(0,min(x,bg.width-1)),max(0,min(y,bg.height-1))))
    def score(x):
        return sum(abs(gray(x+dx+1,y)-gray(x+dx-1,y))+abs(gray(x+dx,y+1)-gray(x+dx,y-1)) for dx,y in edges)
    return max(range(bg.width-(right-left)+1), key=score), bg.width


def cas_slider(session, base, referer):
    headers = {'X-Requested-With':'XMLHttpRequest', 'Referer':referer}
    for _ in range(3):
        session.get(base+'/common/toSliderCaptcha.htl', headers=headers, timeout=20).raise_for_status()
        started = time.monotonic()
        r = session.get(base+'/common/openSliderCaptcha.htl', headers=headers, timeout=20)
        r.raise_for_status()
        challenge = r.json()
        bg, piece = (base64.b64decode(challenge[k]) for k in ['bigImage','smallImage'])
        x, width = locate_gap(bg, piece)
        move = int(x*278/width+0.5)+2
        if not 0 < move <= 240:
            continue
        tracks = [{'a':0,'b':0,'c':0},{'a':0,'b':0,'c':35}]
        for f in [.0667,.122,.211,.367,.5,.622,.733,.778,.822,.867,.889,.911,.944,.967,1]:
            tracks.append({'a':round(move*f),'b':random.randint(-1,1),'c':random.randint(21,36)})
        tracks[-1]['c'] = 70
        tracks.append({'a':move,'b':0,'c':280})
        sign = encrypt_password(json.dumps({'canvasLength':280,'moveLength':move,'tracks':tracks},separators=(',',':')),piece[-16:])
        time.sleep(max(0,1.9-(time.monotonic()-started)))
        r = session.post(base+'/common/verifySliderCaptcha.htl',data={'sign':sign},headers=headers,timeout=20)
        r.raise_for_status()
        if str(r.json().get('errorCode')) == '1':
            return
    raise ValueError('统一认证滑块校验失败，请重试登录')


def new_word_challenge(client):
    stamp = str(int(time.time()*1000))
    data = client.request('GET','/api/captcha/get',{'captchaType':'clickWord','clientUid':'point-'+str(uuid.uuid4()),'ts':stamp,'nocache':stamp})
    if str(data.get('repCode')) != '0000':
        raise ValueError(data.get('repMsg') or '获取点选验证码失败')
    return data['repData']


def verify_words(client, challenge, points):
    if len(points) != len(challenge['wordList']):
        raise ValueError('请按顺序点选所有文字')
    points = [{'x':round(float(p['x'])),'y':round(float(p['y']))} for p in points]
    if any(not (0<=p['x']<=310 and 0<=p['y']<=155) for p in points):
        raise ValueError('验证码坐标超出图片范围')
    plain = json.dumps(points,separators=(',',':'))
    key = challenge.get('secretKey')
    token = challenge.get('token')
    if not token:
        raise ValueError('验证码缺少凭证，请刷新重试')
    result = client.request('POST','/api/captcha/check',{'captchaType':'clickWord','pointJson':encrypt_ecb(key,plain) if key else plain,'token':token})
    if str(result.get('repCode')) != '0000':
        raise ValueError(result.get('repMsg') or '点选验证未通过，请刷新重试')
    value = token+'---'+plain
    return {'captchaToken': token, 'captchaVerification': encrypt_ecb(key,value) if key else value}


_ocr_lock = threading.Lock()
_models = None


def prepare_recognizer():
    global _models
    with _ocr_lock:
        if _models is None:
            try:
                import ddddocr
            except ImportError:
                raise ValueError('自动点选需要安装 ddddocr，或在确认窗口手动完成验证码') from None
            _models = (ddddocr.DdddOcr(det=True,show_ad=False),ddddocr.DdddOcr(show_ad=False))


def recognize_words(challenge):
    prepare_recognizer()
    with _ocr_lock:
        detector, classifier = _models
        raw = base64.b64decode(challenge['originalImageBase64'])
        image = Image.open(io.BytesIO(raw)).convert('RGB')
        matches = {}
        for x1,y1,x2,y2 in detector.detection(raw):
            crop = image.crop((max(0,x1-3),max(0,y1-3),min(image.width,x2+3),min(image.height,y2+3)))
            buffer = io.BytesIO(); crop.save(buffer,format='PNG')
            word = classifier.classification(buffer.getvalue())
            if word in challenge['wordList']:
                matches[word] = {'x':round((x1+x2)/2*310/image.width),'y':round((y1+y2)/2*155/image.height)}
        if any(word not in matches for word in challenge['wordList']):
            raise ValueError('文字识别不完整，请使用手动点选或重试')
        return [matches[word] for word in challenge['wordList']]


def reservation_captcha(client):
    for _ in range(3):
        challenge = new_word_challenge(client)
        try:
            points = recognize_words(challenge)
            return verify_words(client,challenge,points)
        except ValueError:
            continue
    raise ValueError('自动点选未通过，请在确认窗口手动完成验证码')
