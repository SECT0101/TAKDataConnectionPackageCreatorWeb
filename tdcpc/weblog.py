# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keeps download codes out of the logs. The code in /dl/<code> is the only key to a package, so a log
line that shows it would be a working link for as long as it lasts."""
import logging
import re

try:
    from gunicorn.glogging import Logger as _Gunicorn
except ImportError:      # Windows, for local testing: gunicorn does not run there
    _Gunicorn = object

_CODE = re.compile(r'(?i)(/+dl/+)[^/\s"\'?\]]+')


def hide(text):
    return _CODE.sub(r'\1***', text)


class Hide(logging.Filter):
    """For the app's and gunicorn's own messages, tracebacks included."""

    def filter(self, record):
        record.msg, record.args = hide(record.getMessage()), ()
        if record.exc_info and not record.exc_text:
            record.exc_text = hide(logging.Formatter().formatException(record.exc_info))
        return True


class Logger(_Gunicorn):
    def setup(self, cfg):
        super().setup(cfg)
        self.error_log.addFilter(Hide())

    def atoms(self, resp, req, environ, request_time):
        return {k: hide(v) if isinstance(v, str) else v
                for k, v in super().atoms(resp, req, environ, request_time).items()}
