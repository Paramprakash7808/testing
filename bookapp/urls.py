from django.urls import path

from . import api_views, views

urlpatterns = [
    path('', views.home_view, name='home'),
    path('login/', views.login_view, name='login'),
    path('register/', views.register_view, name='register'),
    path('password/change/', views.change_password_view, name='change_password'),
    path('logout/', views.logout_view, name='logout'),
    path('health/', views.health_view, name='health'),
    path('api/v1/health/', views.health_view, name='api_health'),
    path('api/v1/auth/csrf/', api_views.csrf_token_view, name='api_csrf'),
    path('api/v1/auth/login/', api_views.login_api_view, name='api_login'),
    path('api/v1/auth/register/', api_views.register_api_view, name='api_register'),
    path('api/v1/auth/me/', api_views.me_api_view, name='api_me'),
    path(
        'api/v1/auth/password/change/',
        api_views.change_password_api_view,
        name='api_password_change',
    ),
    path('api/v1/auth/logout/', api_views.logout_api_view, name='api_logout'),
]
