#!/usr/bin/env python3

"""
Mikiri CAPTCHA
Copyright (c) Mikiri Security, LLC
Author: Romanov R.
"""

from fastapi import FastAPI, Request, Form
from fastapi.responses import Response, HTMLResponse, StreamingResponse
from fastapi.templating import Jinja2Templates

import core
from core import answers_match
from core import captcha_img_gen
from core import hdr_cpass_progress
from core import hdr_cpass_complete
from core import normalize_ip
from core import rate_limited
from core import request_preprocessing
from core import safe_log_text
from core import session_drop
from core import session_get

from logger import log

##

# Filter forwards at most 64 KB. A smaller cap would hide the puzzle from a
# blocked visitor whose original request still carries a larger body.
MAX_BODY = 65536

app = FastAPI(redirect_slashes=False, docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory='templates')

##

# headers of the CAPTCHA page: the service header plus the CORS fix
hdr_page = {
    **{
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'x-waf-antibot-id, x-waf-antibot-validation',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': (
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        ),
    },
    **hdr_cpass_progress
}


def visitor_ip(request):
    """
    Filter puts the blocked address in X-Waf-Captcha-Ip. Direct calls, and
    the tests, fall back to the TCP peer.
    """

    header_ip = normalize_ip(request.headers.get('x-waf-captcha-ip'))
    if header_ip:
        return header_ip
    if request.client and request.client.host:
        return normalize_ip(request.client.host)
    return ''


def error_response(status_code=500):
    """
    Answer of a broken CAPTCHA.

    It carries no x-waf-captcha-challenge header on purpose: the filter has to
    treat such an answer as a failed exchange, write it to its log and give the
    status code back to the client instead of showing an unusable page.
    """

    return Response(status_code=status_code)


def expired_response(status_code=400):
    """
    Answer to a request of an expired or unknown session.

    The CAPTCHA itself works, the challenge is simply not passed yet, so the
    service header is present and the filter relays the answer as it is.
    """

    headers = dict(hdr_cpass_progress)
    headers['Cache-Control'] = 'no-store'
    return Response(status_code=status_code, headers=headers)


def too_many_response():
    """The visitor is over the request budget. Filter treats this as a failure."""

    return Response(status_code=429)


@app.middleware('http')
async def guard_request(request: Request, call_next):
    # Filter always sends Content-Length and never chunked bodies.
    if request.headers.get('transfer-encoding'):
        return expired_response(413)

    # The form parser runs only on /verify. Other paths must still show the
    # puzzle when Filter forwards the visitor's original multipart request.
    content_type = request.headers.get('content-type', '').lower()
    if request.url.path == '/verify' and content_type.startswith('multipart/'):
        return expired_response(415)

    length = request.headers.get('content-length')
    if length is not None:
        try:
            if int(length) > MAX_BODY:
                return expired_response(413)
        except ValueError:
            return expired_response(400)

    return await call_next(request)


async def captcha_page(request, status=0):
    """Renders the CAPTCHA page with a freshly created session."""

    ip = visitor_ip(request)
    if await rate_limited('page', ip, core.PAGE_RATE_LIMIT):
        return too_many_response()

    sid = await request_preprocessing(ip)
    if not sid:
        return error_response()

    return templates.TemplateResponse(
        request=request,
        name='index.html',
        headers=hdr_page,
        context={'sid': sid, 'status': status}
    )


@app.get('/', response_class=HTMLResponse)
@app.post('/', response_class=HTMLResponse)
@app.options('/', response_class=HTMLResponse)
async def main(request: Request):
    try:
        return await captcha_page(request)

    except Exception as e:
        log.error('An error occurred in /: {}'.format(safe_log_text(e)))
        return error_response()


@app.get('/captcha')
async def captcha(request: Request):
    try:
        ip = visitor_ip(request)
        if await rate_limited('image', ip, core.IMAGE_RATE_LIMIT):
            return too_many_response()

        sid = request.query_params.get('sid')
        r = await captcha_img_gen(sid, ip)

        if not r:
            return expired_response()

        headers = dict(hdr_cpass_progress)
        headers['Cache-Control'] = 'no-store'
        headers['X-Content-Type-Options'] = 'nosniff'
        return StreamingResponse(r, media_type='image/png', headers=headers,
                                 status_code=200)

    except Exception as e:
        log.error('An error occurred in /captcha: {}'.format(safe_log_text(e)))
        return error_response()


# the form fields are optional on purpose: a submit without them has to get
# a new challenge and not a validation error without the service header
@app.post('/verify', response_class=HTMLResponse)
async def verify(request: Request, sid: str = Form(default=''), answer: str = Form(default='')):
    try:

        ip = visitor_ip(request)
        if await rate_limited('verify', ip, core.VERIFY_RATE_LIMIT):
            return too_many_response()

        session = await session_get(sid)

        # unknown, expired, or bound to another address: a new challenge
        if session is None or session.get('ip') != ip:
            return await captcha_page(request, status=0)

        # one attempt per session, and only the caller that deleted the key
        # may report success
        consumed = await session_drop(sid)
        if not consumed:
            return await captcha_page(request, status=0)

        if answers_match(answer, session.get('answer')):
            headers = dict(hdr_cpass_complete)
            headers['Cache-Control'] = 'no-store'
            return Response(content=None, headers=headers, status_code=200)

        return await captcha_page(request, status=1)

    except Exception as e:
        log.error('An error occurred in /verify: {}'.format(safe_log_text(e)))
        return error_response()


@app.api_route('/{path:path}', response_class=HTMLResponse,
               methods=['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
async def any_path(request: Request):
    """
    The filter proxies the request of the blocked client as it is, so the
    CAPTCHA is asked for the path the client was heading to. Every path that
    is not one of the CAPTCHA endpoints above answers with the CAPTCHA page,
    otherwise the filter would receive a 404 without the service header.
    """
    try:
        return await captcha_page(request)

    except Exception as e:
        log.error('An error occurred in /{}: {}'.format(
            safe_log_text(request.path_params.get('path', '')), safe_log_text(e)))
        return error_response()
