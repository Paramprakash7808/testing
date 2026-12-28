from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_http_methods, require_POST

User = get_user_model()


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
        context['error'] = 'Invalid credentials. Please check and try again.'
        return render(request, 'bookapp/login.html', context, status=400)

    login(request, user)
    request.session.set_expiry(None if remember_me else 0)
    return redirect(_safe_next_url(request))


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
    logout(request)
    return redirect('login')
