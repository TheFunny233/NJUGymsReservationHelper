"""查询确认、提交与支付分开，提交结果不明时禁止自动重发。"""
import json
import secrets
import time
from datetime import datetime, timedelta, timezone, date
import requests
from .captcha import reservation_captcha
from .client import InvalidResponse
from .crypto import order_pin

CST = timezone(timedelta(hours=8))


class NoAvailableSlots(ValueError):
    pass


class SlotUnavailable(ValueError):
    pass


class OrderRejected(ValueError):
    """学校明确拒绝了订单。"""


class SlotAttemptFailed(ValueError):
    def __init__(self, slot, message):
        self.slot = slot
        super().__init__(message)


class PlanCancelled(ValueError):
    pass


def now():
    return datetime.now(CST)


def reservation_buddies(data):
    site = data.get('siteParam') or {}
    order = data.get('orderParamView') or {}
    return {
        'minBuddies': int(site.get('buddyNumMin') or 0),
        'maxBuddies': site.get('buddyNumMax'),
        'buddies': order.get('buddyList') or [],
    }


def _slot_bookable(data, space, period):
    if not space or not period:
        return False
    if int(data.get('isTakeUp') or 0) == 1 or int(space.get('isTakeUp') or 0) == 1 or int(period.get('isTakeUp') or 0) == 1:
        return False
    cell = space.get(str(period['id'])) or {}
    if cell.get('takeUp') or int(cell.get('isTakeUp') or 0) == 1 or cell.get('adminTake'):
        return False
    if int(cell.get('reservationStatus') or 0) not in (1, 33):
        return False
    total = int(data.get('reservationTotalNum') or 1)
    if total > 1 and int(cell.get('alreadyNum') or 0) >= total:
        return False
    return True


def make_quote(client, site_id, day, space_id, time_id):
    date.fromisoformat(day)
    if day < now().date().isoformat():
        raise ValueError('不能预约过去的日期')
    data = client.day(site_id,day)
    space = next((s for s in data['reservationDateSpaceInfo'].get(day,[]) if str(s['id'])==str(space_id)),None)
    period = next((t for t in data['spaceTimeInfo'] if str(t['id'])==str(time_id)),None)
    if not _slot_bookable(data, space, period):
        raise SlotUnavailable('该场次已不可约，请刷新时段')
    return _quote_from_slot(data, site_id, day, space, period)


def _quote_from_slot(data, site_id, day, space, period):
    current = now()
    if day < current.date().isoformat() or (day == current.date().isoformat() and period['beginTime'] <= current.strftime('%H:%M')):
        raise ValueError('该时段已开始，请选择其他时段')
    time_id = str(period['id'])
    order = json.dumps([{'spaceId':str(space['id']),'timeId':time_id}],separators=(',',':'))
    params = {'venueSiteId':site_id,'reservationDate':day,'weekStartDate':(data.get('reservationDateList') or [day])[0],'reservationOrderJson':order,'token':data['token']}
    # The current student UI reads confirmation data from day/info; the old
    # order/info route now redirects to /venue/404 for this role.
    info = data.get('orderParamView') or {}
    venue = data.get('siteParam') or {}
    params.update(reservationType=-1,phone=info.get('phone'),addBuddyType=1)
    cell = space[time_id]
    price = cell.get('orderFee') or 0
    return {'id':secrets.token_urlsafe(18),'params':params,'created':time.monotonic(),'used':False,
            **reservation_buddies(data),'price':price,'cell':cell,'captchaRequired':str(info.get('isCaptchaCheck'))=='1',
            'venueName':venue.get('venueName',''),'siteName':venue.get('siteName',''),
            'startTime':period['beginTime'],'endTime':period['endTime'],'spaceName':space.get('spaceName',''),
            'label':f"{day} {period['beginTime']}–{period['endTime']} · {space.get('spaceName','')}"}


def record(state, message, status='failed', trade_no=None, details=None):
    entry = {'id':secrets.token_urlsafe(12),'message':message,'status':status,'tradeNo':trade_no,'at':now().strftime('%Y-%m-%d %H:%M:%S')}
    if details:entry.update(details)
    state['history'].insert(0,entry)
    del state['history'][100:]
    if state.get('_persist'):state['_persist']()
    return entry


def quote_price(quote, buddies):
    cell = quote['cell']
    base = float(cell.get('orderFee') or 0)
    if str(cell.get('isBuddyFee')) != '1':
        return base
    fees = cell.get('feeRuleMap') or {}
    amounts = []
    for buddy in quote['buddies']:
        if str(buddy['id']) not in buddies:
            continue
        rule = fees.get(str(buddy.get('userRoleId'))) or {}
        price = rule.get('price',base)
        if str(buddy.get('userRoleId')) == '20' and str(buddy.get('buddyType')) == '2':
            price = cell.get('buddyChildPrice') or 0
        amounts.append(float(price or 0))
    return round(max([base]+amounts) if str(cell.get('totalFeeType'))=='2' else base+sum(amounts),2)


def pay_order(state, entry):
    if entry['status'] != 'unpaid':
        raise ValueError('此订单不能重复支付，请在学校平台核对订单状态')
    if float(entry.get('amount') or 0) > 0:
        entry['message'] = '订单已创建，请通过学校平台选择支付方式并付款'
        return entry
    entry['status'] = 'paying'
    if state.get('_persist'):state['_persist']()
    try:
        result = state['client'].request('POST','/api/venue/finances/order/pay',{'venueTradeNo':entry['tradeNo'],'isApp':0})
    except requests.RequestException:
        entry.update(status='unknown',message='支付结果待确认，请到学校平台查看，勿重复支付')
    except ValueError as e:
        entry.update(status='unpaid',message=f'订单已创建，支付未完成：{e}')
    else:
        if isinstance(result,dict) and any(result.get(k) for k in ['payUrl','schoolPayUrl','payCode']):
            entry.update(status='unpaid',message='订单已创建，请到学校平台完成支付')
        else:
            entry.update(status='paid',message='预约及支付成功')
    if state.get('_persist'):state['_persist']()
    return entry


def submit(state, quote, buddies, pay=False, cancelled=None, stage=None):
    if cancelled is not None and cancelled.is_set():
        raise PlanCancelled('计划已取消')
    if quote['used']:
        raise ValueError('本次确认已使用，请到执行记录查看结果')
    if time.monotonic()-quote['created'] > 240:
        raise ValueError('确认信息已过期，请重新选择场次')
    buddies = list(dict.fromkeys(str(b) for b in buddies))
    available = {str(b['id']) for b in quote['buddies']}
    if not set(buddies).issubset(available):
        raise ValueError('请选择学校返回的常用同伴')
    if len(buddies) < quote['minBuddies']:
        raise ValueError(f"至少需要 {quote['minBuddies']} 位同伴")
    maximum = quote.get('maxBuddies')
    if maximum is not None and int(maximum)>0 and len(buddies)>int(maximum):
        raise ValueError(f'最多可选 {maximum} 位同伴')
    params = dict(quote['params'])
    price = quote_price(quote,buddies)
    if quote.get('captchaRequired'):
        if stage:
            stage('captcha','正在验证预约验证码')
        proof = quote.get('captchaProof') or reservation_captcha(state['client'])
        params.update(proof)
    params.update(totalAmt=price,orderPrice=price,orderPin=order_pin())
    if buddies:
        params['buddyIds'] = ','.join(buddies)
    if cancelled is not None and cancelled.is_set():
        raise PlanCancelled('计划已取消')
    if stage:
        stage('submitting','正在提交预约')
    quote['used'] = True
    details={k:quote.get(k,'') for k in ['venueName','siteName','startTime','endTime','spaceName']}
    details.update(reservationDate=quote['params']['reservationDate'],quoteId=quote['id'])
    try:
        result = state['client'].request('POST','/api/reservation/order/submit',params)
    except (requests.RequestException, InvalidResponse):
        return record(state,'提交结果待确认，请到学校平台查看订单，勿重复提交','unknown',details=details)
    except ValueError as e:
        record(state,f'预约未完成：{e}',details=details)
        raise OrderRejected(str(e)) from e
    trade_no = (result.get('tradeNo') or (result.get('orderInfo') or {}).get('tradeNo')) if isinstance(result,dict) else None
    if not trade_no:
        return record(state,'学校返回成功，但缺少订单号，请到学校平台核对','unknown',details=details)
    entry = record(state,quote['label']+' · 订单已创建，待支付','unpaid',str(trade_no),details=details)
    entry.update({k:quote.get(k,'') for k in ['venueName','siteName','startTime','endTime','spaceName']})
    entry['reservationDate']=quote['params']['reservationDate']
    entry['amount'] = (result.get('totalAmt') or result.get('orderPrice') or price)
    entry['paymentUrl'] = 'https://ggtypt.nju.edu.cn/venue/pay-order?tradeNo='+str(trade_no)
    if state.get('_persist'):state['_persist']()
    if pay:
        return pay_order(state,entry)
    return entry


def auto_reserve(state, task, cancelled=None, stage=None, excluded=()):
    client = state['client']
    data = client.day(task['siteId'],task['date'])
    time_map = {t['beginTime']:t for t in data['spaceTimeInfo']}
    search = list(dict.fromkeys(task['priority']))
    if task['flexible']:
        search += [t for t in sorted(time_map) if t not in search]
    for start in search:
        if start not in time_map or task['date']==now().date().isoformat() and start<=now().strftime('%H:%M'):
            continue
        period = time_map[start]
        for space in data['reservationDateSpaceInfo'].get(task['date'],[]):
            if cancelled is not None and cancelled.is_set():
                raise PlanCancelled('计划已取消')
            slot = (str(space['id']), str(period['id']))
            if slot in excluded or not _slot_bookable(data, space, period):
                continue
            quote = _quote_from_slot(data, task['siteId'], task['date'], space, period)
            buddies = list(task['buddyIds'])
            for b in quote['buddies']:
                if len(buddies)>=quote['minBuddies']:
                    break
                if str(b['id']) not in buddies:
                    buddies.append(str(b['id']))
            try:
                return submit(state,quote,buddies,task['pay'],cancelled=cancelled,stage=stage)
            except PlanCancelled:
                raise
            except (ValueError, requests.RequestException) as error:
                # 提交后只有明确拒单才可换场，不能因后续支付或保存出错再下单。
                if quote['used'] and not isinstance(error, OrderRejected):
                    raise
                reason = '连接学校服务失败' if isinstance(error, requests.RequestException) else str(error)
                if not quote['used']:
                    record(state, f"{quote['label']} · 预约未完成：{reason}")
                raise SlotAttemptFailed(slot, reason) from error
    raise NoAvailableSlots('没有符合条件的空闲场次')
