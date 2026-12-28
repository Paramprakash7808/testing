import json
import logging

from django.contrib.auth import get_user_model, login, logout, update_session_auth_hash
from django.db import IntegrityError
from django.http import JsonResponse
from django.middleware.csrf import get_token
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_variables
from django.views.decorators.http import require_GET, require_POST

from .views import (
    _authenticate_by_identifier,
    _time_greeting,
    _validate_password_change,
    _validate_registration,
)

User = get_user_model()
logger = logging.getLogger(__name__)


def _json_error(message, status):
    return JsonResponse({'error': message}, status=status)


def _serialize_user(user):
    return {
        'id': user.pk,
        'username': user.username,
        'email': user.email,
        'is_active': user.is_active,
    }


def _parse_json_object(request):
    try:
        payload = json.loads(request.body.decode('utf-8') or '')
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _json_error('Invalid JSON payload.', 400)
    if not isinstance(payload, dict):
        return None, _json_error('JSON body must be an object.', 400)
    return payload, None


def _require_string_fields(data, field_names):
    values = {}
    for name in field_names:
        raw = data.get(name)
        if raw is None:
            values[name] = ''
        elif isinstance(raw, str):
            values[name] = raw
        else:
            return None, _json_error(f'{name} must be a string.', 400)
    return values, None


@never_cache
@require_GET
def csrf_token_view(request):
    """Issue a CSRF cookie and return its token for unsafe API requests."""
    return JsonResponse({'csrfToken': get_token(request)})


@never_cache
@require_POST
@sensitive_variables('password', 'values')
def login_api_view(request):
    """Authenticate by username or email and create a session cookie."""
    data, err = _parse_json_object(request)
    if err:
        return err

    values, err = _require_string_fields(data, ('identifier', 'password'))
    if err:
        return err

    remember_me = data.get('remember_me', False)
    if not isinstance(remember_me, bool):
        return _json_error('remember_me must be a boolean.', 400)

    identifier = values['identifier'].strip()
    password = values['password']
    if not identifier or not password:
        return _json_error('Please enter both your username or email and password.', 400)

    user = _authenticate_by_identifier(request, identifier, password)
    if user is None:
        logger.warning('API failed login attempt for identifier=%r', identifier)
        return _json_error('Invalid credentials.', 401)

    login(request, user)
    request.session.set_expiry(None if remember_me else 0)
    logger.info('API user signed in: username=%s', user.username)
    return JsonResponse({'user': _serialize_user(user), 'greeting': _time_greeting()})


@never_cache
@require_POST
@sensitive_variables('password', 'confirm_password', 'values')
def register_api_view(request):
    """Create a user account, enforce uniqueness/password policy, and sign in."""
    data, err = _parse_json_object(request)
    if err:
        return err

    values, err = _require_string_fields(
        data, ('username', 'email', 'password', 'confirm_password')
    )
    if err:
        return err

    username = values['username'].strip()
    email = values['email'].strip().lower()
    password = values['password']
    confirm_password = values['confirm_password']

    error, status_code = _validate_registration(
        username, email, password, confirm_password
    )
    if error:
        return _json_error(error, status_code)

    try:
        user = User.objects.create_user(username=username, email=email, password=password)
    except IntegrityError:
        return _json_error('That username is already taken.', 409)

    login(request, user)
    logger.info('API new user registered: username=%s', user.username)
    return JsonResponse({'user': _serialize_user(user)}, status=201)


@never_cache
@require_GET
def me_api_view(request):
    """Return the currently authenticated user's safe profile fields."""
    if not request.user.is_authenticated:
        return _json_error('Authentication required.', 401)
    return JsonResponse(
        {'user': _serialize_user(request.user), 'greeting': _time_greeting()}
    )


@never_cache
@require_POST
@sensitive_variables('current_password', 'new_password', 'confirm_password', 'values')
def change_password_api_view(request):
    """Verify current password, update password, and keep session active."""
    if not request.user.is_authenticated:
        return _json_error('Authentication required.', 401)

    data, err = _parse_json_object(request)
    if err:
        return err

    values, err = _require_string_fields(
        data, ('current_password', 'new_password', 'confirm_password')
    )
    if err:
        return err

    error = _validate_password_change(
        request.user,
        values['current_password'],
        values['new_password'],
        values['confirm_password'],
    )
    if error:
        return _json_error(error, 400)

    request.user.set_password(values['new_password'])
    request.user.save(update_fields=['password'])
    update_session_auth_hash(request, request.user)
    logger.info('API password updated: username=%s', request.user.username)
    return JsonResponse({'message': 'Password updated successfully.'})


@never_cache
@require_POST
def logout_api_view(request):
    """Clear the active session cookie."""
    if request.user.is_authenticated:
        logger.info('API user signed out: username=%s', request.user.username)
    logout(request)
    return JsonResponse({'message': 'Signed out.'})
