"""Activation-relative validity shared by bridge execution and enrollment receipts."""
import datetime as dt


def relative(request):
    mode = request.get('validityStartsAt')
    if mode is None and 'durationDays' not in request:
        return False  # Historical absolute-expiry requests retain their contract.
    days = request.get('durationDays')
    if (mode != 'activation' or request.get('action') not in ('create', 'renew')
            or type(days) is not int or not 1 <= days <= 365
            or ('purchasedDays' in request and request['purchasedDays'] != days)):
        raise ValueError('ACTIVATION_VALIDITY_INVALID')
    return True


def instant(value):
    if not isinstance(value, str):
        raise ValueError('ACTIVATION_INSTANT_INVALID')
    parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('ACTIVATION_INSTANT_INVALID')
    return parsed


def receipt(request, now):
    if not relative(request) or now.tzinfo is None:
        raise ValueError('ACTIVATION_VALIDITY_INVALID')
    # Match panel millisecond precision; both dates use the same clock sample.
    activated = now.astimezone(dt.timezone.utc).replace(microsecond=now.microsecond // 1000 * 1000)
    expiry = activated + dt.timedelta(days=request['durationDays'])
    return {'activatedAt': activated.isoformat(timespec='milliseconds'),
            'expiresAt': expiry.isoformat(timespec='milliseconds')}


def confirmed_expiry(request, result):
    """Enrollment checks the verified activation receipt, not checkout's estimate."""
    if not relative(request):
        return request.get('targetExpiresAt')
    activated = instant(result.get('activatedAt'))
    expiry = instant(result.get('expiresAt'))
    if expiry != activated + dt.timedelta(days=request['durationDays']):
        raise ValueError('ACTIVATION_RECEIPT_INVALID')
    return result['expiresAt']
