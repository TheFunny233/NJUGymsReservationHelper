"""学校订单退订。只读核对可重试，取消请求只发送一次。"""
import secrets
import time
from datetime import datetime, timedelta

import requests

from .reservation import CST, now


def _check(client, trade):
    page = client.request('GET', '/api/orders/mine', {'page': 0, 'size': 10, 'tradeNo': trade})
    order = next((row for row in (page or {}).get('content', []) if row.get('tradeNo') == trade), None)
    if not order:
        raise ValueError('在学校平台未查到该订单，请核对登录账号')
    if str(order.get('orderStatus')) == '2':
        return {'cancelled': True}
    if str(order.get('orderStatus')) != '1':
        raise ValueError('该订单当前不能取消')
    paid = str(order.get('payStatus')) == '2'
    if (not paid and str(order.get('payStatus')) != '1') or order.get('isTimePay') or order.get('isCredit'):
        return {'schoolOnly': True}
    if paid and (order.get('payType') or order.get('couponUseId') or order.get('amountFee') not in (0, '0', '0.00')):
        return {'schoolOnly': True}

    start = datetime.fromisoformat(order['reservationStartDate']).replace(tzinfo=CST)
    end = datetime.fromisoformat(order['reservationEndDate']).replace(tzinfo=CST)
    minutes = 0
    if paid or order.get('payType'):
        minutes = int(order.get('advanceCancelTime') or 0)
        if minutes <= 0:
            rule = client.request('GET', '/api/sys_sets/key/advanceCancelOrder', {'bftSysKey': 'advanceEntryVenueTime'})
            minutes = int((rule or {}).get('sysVal') or 0)
    deadline = start - timedelta(minutes=max(0, minutes))
    if now() >= deadline:
        raise ValueError(f'已过取消截止时间（{deadline:%m-%d %H:%M}）')
    notice = client.request('GET', '/api/orders/cancel_tip') if paid else None
    return {
        'tradeNo': trade, 'paid': paid,
        'place': ' · '.join(filter(None, (order.get('venueName'), order.get('siteName'), order.get('venueSpaceName')))),
        'period': f'{start:%Y-%m-%d %H:%M}–{end:%H:%M}',
        'deadline': deadline.isoformat(), 'tip': (notice or {}).get('tip') or '',
    }


def cancel_reservation(runtime, state, record_id, confirmation=None):
    entry = next((r for r in state['history'] if r['id'] == record_id), None)
    if not entry or not entry.get('tradeNo') or entry['status'] not in ('paid', 'unpaid', 'cancel_pending'):
        raise ValueError('该记录没有可取消的订单')
    previews = state.setdefault('_cancelPreviews', {})
    previous = previews.pop(record_id, None)
    if confirmation is not None and (not previous or previous[0] != confirmation or time.monotonic() >= previous[1]):
        raise ValueError('确认已失效，请重新核对订单')

    info = runtime.business(state, lambda client: _check(client, entry['tradeNo']))
    if info.get('cancelled'):
        entry.update(status='cancelled', message='预约已取消')
        runtime.save()
        return info
    if info.get('schoolOnly') or entry['status'] == 'cancel_pending':
        return {'schoolOnly': True}
    if confirmation is None:
        token = secrets.token_urlsafe(18)
        previews[record_id] = (token, time.monotonic() + 180, info)
        return dict(info, confirmation=token)
    if previous[2] != info or now() >= datetime.fromisoformat(info['deadline']):
        raise ValueError('订单信息或取消条件已变化，请重新核对')

    # Persist before sending. A restart or lost response must not trigger a replay.
    old_status, old_message = entry['status'], entry['message']
    entry.update(status='cancel_pending', message='取消结果待核对，请查看学校订单')
    runtime.save()
    try:
        state['client'].request('POST', '/api/venue/finances/order/cancel',
                                 {'venueTradeNo': entry['tradeNo'], 'remark': ''})
    except requests.RequestException:
        return {'pending': True}
    except ValueError:
        entry.update(status=old_status, message=old_message)
        runtime.save()
        raise
    entry.update(status='cancelled', message='预约已取消')
    runtime.save()
    return {'cancelled': True}
