"""Pinned proxy attribution candidate; no writes or reloads in this module.

HAProxy supplies the connection source over PROXY v2 to loopback-only nginx.
nginx overwrites client-supplied forwarding headers before forwarding to Xray.
"""
import hashlib

HAPROXY_SHA = '41d30687cb579f5b4f5b1cdba1dd130ce9bf9bc177729be4132c48e1102b0351'
NGINX_SHA = '673fffe13102335a79fec3747246090eaff3fa8bcdd91bbaddbf2f90f3337610'


def candidate(haproxy, nginx):
    if hashlib.sha256(haproxy).hexdigest() != HAPROXY_SHA or hashlib.sha256(nginx).hexdigest() != NGINX_SHA:
        raise ValueError('PROXY_SOURCE_BASELINE_CHANGED')
    return transform(haproxy, nginx)


def transform(haproxy, nginx):
    """Caller must establish its reviewed baseline before applying this transform."""
    haproxy, nginx = haproxy.decode(), nginx.decode()
    for service, port in [('ws', 1010), ('grpc', 1013)]:
        before = f'server {service}_server 127.0.0.1:{port} check'
        if haproxy.count(before) != 1:
            raise ValueError('PROXY_SOURCE_LAYOUT_CHANGED')
        haproxy = haproxy.replace(before, before + ' send-proxy-v2')
        before = f'listen 127.0.0.1:{port} '
        if nginx.count(before) != 1:
            raise ValueError('PROXY_SOURCE_LAYOUT_CHANGED')
        nginx = nginx.replace(before, before + 'proxy_protocol ')
    # Never append an untrusted incoming XFF chain. Xray sees only the source
    # attested by our directly connected HAProxy, not a customer's header.
    nginx = nginx.replace('X-Real-IP $http_x_forwarded_for;', 'X-Real-IP $proxy_protocol_addr;')
    nginx = nginx.replace('X-Forwarded-For $http_x_forwarded_for;', 'X-Forwarded-For $proxy_protocol_addr;')
    if '$http_x_forwarded_for' in nginx:
        raise ValueError('PROXY_SOURCE_HEADER_UNREVIEWED')
    return haproxy.encode(), nginx.encode()
