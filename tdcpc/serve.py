# SPDX-License-Identifier: AGPL-3.0-or-later
"""Starts TDCPC Web in the container.

Gunicorn listens on a socket file inside the container, which nothing outside the container can
reach, and the front door (frontdoor.py) in front of it on TDCPC_BIND: with its own HTTPS (TDCPC_TLS=1,
with a secret made fresh at every start),
or behind Caddy as plain HTTP on 127.0.0.1. If either stops, the container stops and Docker starts it again.
"""
import os
import secrets
import signal
import subprocess
import sys
import threading

SOCKET = '/tmp/tdcpc-web.sock'


def gunicorn_cmd(bind):
    return [sys.executable, '-m', 'gunicorn', '--no-control-socket', '--bind', bind, '--workers', '1',
            '--threads', '8', '--timeout', '900', '--worker-tmp-dir', '/dev/shm', '--access-logfile', '-',
            '--logger-class', 'tdcpc.weblog.Logger',
            '--access-logformat', '%({x-forwarded-for}i)s %(t)s "%(m)s %(U)s %(H)s" %(s)s %(B)s',
            'tdcpc.web:create_app()']


def main():
    bind = os.environ.get('TDCPC_BIND', '127.0.0.1:8096')
    tls = bool(os.environ.get('TDCPC_TLS'))
    secret, env = '', dict(os.environ)
    if tls:
        secret = secrets.token_hex(32)
        env.update(TDCPC_PROXY_SECRET=secret, TDCPC_BEHIND_PROXY='1')
    try:
        os.unlink(SOCKET)
    except FileNotFoundError:
        pass
    app = subprocess.Popen(gunicorn_cmd('unix:' + SOCKET), env=env)

    def watch():
        app.wait()
        os._exit(1)   # the app stopped: stop the container so Docker restarts it
    threading.Thread(target=watch, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: (app.terminate(), os._exit(0)))
    from .frontdoor import run
    try:
        run(bind, SOCKET, secret, tls)
    finally:
        app.terminate()


if __name__ == '__main__':
    main()
