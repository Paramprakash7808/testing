import logging

from django.contrib.auth import (
    authenticate,
    get_user_model,
    login,
    logout,
    update_session_auth_hash,
)
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, OperationalError, connection
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_http_methods, require_POST

User = get_user_model()
logger = logging.getLogger(__name__)


def _authenticate_by_identifier(request, identifier, password):
    """Match by username first, then fall back to case-insensitive email."""
    user = authenticate(request, username=identifier, password=password)
    if user is not None or '@' not in identifier:
        return user

    usernames = User.objects.filter(email__iexact=identifier).values_list(
        'username', flat=True
    )
    for username in usernames:
        user = authenticate(request, username=username, password=password)
        if user is not None:
            return user
    return None


def _safe_next_url(request):
    """Return the requested redirect path only when it targets this host."""
    candidate = (request.POST.get('next') or request.GET.get('next') or '').strip()
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return reverse('home')


def _time_greeting(hour=None):
    """Return a friendly greeting based on the current server hour."""
    current_hour = timezone.localtime().hour if hour is None else hour
    if current_hour < 12:
        return 'Good morning'
    if current_hour < 17:
        return 'Good afternoon'
    return 'Good evening'


def _password_error(password, confirm_password, user=None):
    """Validate confirmation match and Django password rules."""
    if password != confirm_password:
        return 'Passwords do not match.'
    try:
        validate_password(password, user=user)
    except ValidationError as exc:
        return ' '.join(exc.messages)
    return None


def _validate_registration(username, email, password, confirm_password):
    """Validate new account inputs and return (error_message, http_status)."""
    if not username or not email or not password:
        return 'Please complete username, email, and password.', 400
    try:
        validate_email(email)
    except ValidationError:
        return 'Please enter a valid email address.', 400
    if User.objects.filter(username__iexact=username).exists():
        return 'That username is already taken.', 409
    if User.objects.filter(email__iexact=email).exists():
        return 'An account with this email already exists.', 409
    pw_error = _password_error(
        password,
        confirm_password,
        user=User(username=username, email=email),
    )
    return (pw_error, 400) if pw_error else (None, None)


def _validate_password_change(user, current_password, new_password, confirm_password):
    """Verify current password and validate replacement password."""
    if not current_password or not new_password:
        return 'Please enter both your current and new password.'
    if not user.check_password(current_password):
        return 'Current password is incorrect.'
    if new_password == current_password:
        return 'New password must be different from your current password.'
    return _password_error(new_password, confirm_password, user=user)


@sensitive_post_parameters('password')
@never_cache
@require_http_methods(['GET', 'POST'])
def login_view(request):
    """Sign in a user by username or email with optional session persistence."""
    if request.user.is_authenticated:
        return redirect('home')

    next_url = request.POST.get('next') or request.GET.get('next') or ''
    if request.method == 'GET':
        return render(request, 'bookapp/login.html', {'next': next_url})

    identifier = request.POST.get('identifier', '').strip()
    password = request.POST.get('password', '')
    remember_me = bool(request.POST.get('remember_me'))

    context = {
        'identifier': identifier,
        'remember_me': remember_me,
        'next': next_url,
    }

    if not identifier or not password:
        context['error'] = 'Please enter both your username or email and password.'
        return render(request, 'bookapp/login.html', context, status=400)

    user = _authenticate_by_identifier(request, identifier, password)
    if user is None:
        logger.warning('Failed login attempt for identifier=%r', identifier)
        context['error'] = 'Invalid credentials. Please check and try again.'
        return render(request, 'bookapp/login.html', context, status=400)

    login(request, user)
    request.session.set_expiry(None if remember_me else 0)
    logger.info('User signed in: username=%s', user.username)
    return redirect(_safe_next_url(request))


@sensitive_post_parameters('password', 'confirm_password')
@never_cache
@require_http_methods(['GET', 'POST'])
def register_view(request):
    """Register a new account with unique username/email and sign in immediately."""
    if request.user.is_authenticated:
        return redirect('home')

    if request.method == 'GET':
        return render(request, 'bookapp/register.html')

    username = request.POST.get('username', '').strip()
    email = request.POST.get('email', '').strip().lower()
    password = request.POST.get('password', '')
    confirm_password = request.POST.get('confirm_password', '')

    error, _status = _validate_registration(username, email, password, confirm_password)
    if error:
        return render(
            request,
            'bookapp/register.html',
            {'username': username, 'email': email, 'error': error},
            status=400,
        )

    try:
        user = User.objects.create_user(username=username, email=email, password=password)
    except IntegrityError:
        return render(
            request,
            'bookapp/register.html',
            {'username': username, 'email': email, 'error': 'That username is already taken.'},
            status=400,
        )

    login(request, user)
    logger.info('New user registered: username=%s', user.username)
    return redirect('home')


@sensitive_post_parameters('current_password', 'new_password', 'confirm_password')
@never_cache
@login_required(login_url='login')
@require_http_methods(['GET', 'POST'])
def change_password_view(request):
    """Update the signed-in user's password while keeping their session active."""
    if request.method == 'GET':
        return render(request, 'bookapp/change_password.html')

    current_password = request.POST.get('current_password', '')
    new_password = request.POST.get('new_password', '')
    confirm_password = request.POST.get('confirm_password', '')

    error = _validate_password_change(
        request.user, current_password, new_password, confirm_password
    )
    if error:
        return render(
            request,
            'bookapp/change_password.html',
            {'error': error},
            status=400,
        )

    request.user.set_password(new_password)
    request.user.save(update_fields=['password'])
    update_session_auth_hash(request, request.user)
    logger.info('Password updated: username=%s', request.user.username)
    return redirect('home')


@login_required(login_url='login')
@require_GET
def home_view(request):
    """Render a simple authenticated landing page."""
    return render(
        request,
        'bookapp/home.html',
        {'greeting': _time_greeting()},
    )


@require_POST
def logout_view(request):
    """End the active session and return to the login screen."""
    if request.user.is_authenticated:
        logger.info('User signed out: username=%s', request.user.username)
    logout(request)
    return redirect('login')


@never_cache
@require_GET
def health_view(request):
    """Verify application and database readiness for load balancers."""
    try:
        connection.ensure_connection()
    except OperationalError:
        logger.exception('Health check database connection failed')
        return JsonResponse(
            {'status': 'error', 'database': 'unavailable'},
            status=503,
        )
    return JsonResponse({'status': 'ok', 'database': 'ok'})
