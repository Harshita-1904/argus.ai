import functools
import logging

from flask import session, redirect, url_for, request, abort

from argus.web.db import get_user

logger = logging.getLogger(__name__)


def login_user(user_dict):
    session['user_id'] = user_dict['id']
    session['username'] = user_dict['username']
    session['role'] = user_dict['role']
    session.permanent = True


def logout_user():
    session.clear()


def current_user():
    user_id = session.get('user_id')
    if not user_id:
        return None
    return get_user(user_id)


def login_required(f):
    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get('user_id'):
            if request.is_json or request.path.startswith('/api/'):
                abort(401)
            return redirect(url_for('login_page'))
        return f(*args, **kwargs)
    return wrapped


def admin_required(f):
    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get('user_id'):
            if request.is_json or request.path.startswith('/api/'):
                abort(401)
            return redirect(url_for('login_page'))
        if session.get('role') != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return wrapped
