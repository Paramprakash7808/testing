import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import OperationalError
from django.test import Client, TestCase
from django.urls import reverse

User = get_user_model()


class LoginFlowTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='alice',
            email='alice@example.com',
            password='correct-horse-battery',
        )

    def test_login_page_renders_form(self):
        response = self.client.get('/login/')

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'name="identifier"')
        self.assertContains(response, 'name="password"')

    def test_login_with_username_authenticates_and_redirects_home(self):
        response = self.client.post(
            '/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )

        self.assertRedirects(response, '/')
        self.assertIn('_auth_user_id', self.client.session)

        home = self.client.get('/')
        self.assertEqual(home.status_code, 200)
        self.assertContains(home, 'alice')

    def test_login_with_email_case_insensitive_authenticates(self):
        response = self.client.post(
            '/login/',
            {'identifier': 'ALICE@Example.com', 'password': 'correct-horse-battery'},
        )

        self.assertRedirects(response, '/')
        self.assertEqual(int(self.client.session['_auth_user_id']), self.user.pk)

    def test_login_rejects_wrong_password_and_preserves_identifier(self):
        response = self.client.post(
            '/login/',
            {'identifier': 'alice', 'password': 'wrong-password'},
        )

        self.assertEqual(response.status_code, 400)
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertContains(response, 'value="alice"', status_code=400)

    def test_login_rejects_empty_fields(self):
        response = self.client.post('/login/', {'identifier': '   ', 'password': ''})

        self.assertEqual(response.status_code, 400)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_login_rejects_inactive_user(self):
        self.user.is_active = False
        self.user.save(update_fields=['is_active'])

        response = self.client.post(
            '/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )

        self.assertEqual(response.status_code, 400)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_remember_me_controls_session_expiry(self):
        self.client.post(
            '/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )
        self.assertTrue(self.client.session.get_expire_at_browser_close())

        self.client.logout()
        self.client.post(
            '/login/',
            {
                'identifier': 'alice',
                'password': 'correct-horse-battery',
                'remember_me': 'on',
            },
        )
        self.assertFalse(self.client.session.get_expire_at_browser_close())

    def test_login_respects_safe_next_url_and_blocks_external_redirect(self):
        safe_response = self.client.post(
            '/login/?next=/login/%3Ffrom%3D1',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )
        self.assertRedirects(safe_response, '/login/?from=1', fetch_redirect_response=False)

        self.client.logout()
        evil_response = self.client.post(
            '/login/?next=https://evil.example/phish',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )
        self.assertRedirects(evil_response, '/')

    def test_home_requires_login_and_authenticated_user_skips_login_page(self):
        anon_home = self.client.get('/')
        self.assertRedirects(anon_home, '/login/?next=/', fetch_redirect_response=False)

        self.client.force_login(self.user)
        already_in = self.client.get(reverse('login'))
        self.assertRedirects(already_in, '/')

    def test_logout_requires_post_and_clears_session(self):
        self.client.force_login(self.user)

        get_logout = self.client.get('/logout/')
        self.assertEqual(get_logout.status_code, 405)
        self.assertIn('_auth_user_id', self.client.session)

        post_logout = self.client.post('/logout/')
        self.assertRedirects(post_logout, '/login/')
        self.assertNotIn('_auth_user_id', self.client.session)


class AuthenticationFlowTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='alice',
            email='alice@example.com',
            password='correct-horse-battery',
        )

    def test_register_page_renders_form(self):
        response = self.client.get('/register/')

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'name="username"')
        self.assertContains(response, 'name="email"')
        self.assertContains(response, 'name="password"')
        self.assertContains(response, 'name="confirm_password"')

    def test_register_creates_user_normalizes_email_and_logs_in(self):
        response = self.client.post(
            '/register/',
            {
                'username': 'bob',
                'email': 'BOB@Example.COM',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )

        self.assertRedirects(response, '/')
        created = User.objects.get(username='bob')
        self.assertEqual(created.email, 'bob@example.com')
        self.assertEqual(int(self.client.session['_auth_user_id']), created.pk)

    def test_register_redirects_already_authenticated_user(self):
        self.client.force_login(self.user)

        response = self.client.get(reverse('register'))

        self.assertRedirects(response, '/')

    def test_register_rejects_duplicate_username_case_insensitive(self):
        response = self.client.post(
            '/register/',
            {
                'username': 'ALICE',
                'email': 'newalice@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(User.objects.count(), 1)

    def test_register_rejects_duplicate_email_case_insensitive(self):
        response = self.client.post(
            '/register/',
            {
                'username': 'alice2',
                'email': 'ALICE@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(User.objects.count(), 1)

    def test_register_rejects_invalid_email_and_mismatched_passwords(self):
        bad_email = self.client.post(
            '/register/',
            {
                'username': 'bob',
                'email': 'not-an-email',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )
        self.assertEqual(bad_email.status_code, 400)
        self.assertFalse(User.objects.filter(username='bob').exists())

        mismatch = self.client.post(
            '/register/',
            {
                'username': 'bob',
                'email': 'bob@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'different-password-99',
            },
        )
        self.assertEqual(mismatch.status_code, 400)
        self.assertFalse(User.objects.filter(username='bob').exists())

    def test_register_enforces_django_password_validators(self):
        response = self.client.post(
            '/register/',
            {
                'username': 'bob',
                'email': 'bob@example.com',
                'password': '12345678',
                'confirm_password': '12345678',
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(User.objects.filter(username='bob').exists())

    def test_change_password_requires_authentication(self):
        response = self.client.get('/password/change/')

        self.assertRedirects(
            response,
            '/login/?next=/password/change/',
            fetch_redirect_response=False,
        )

    def test_change_password_updates_password_and_keeps_session(self):
        self.client.force_login(self.user)

        response = self.client.post(
            '/password/change/',
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'fresh-mountain-river-99',
            },
        )

        self.assertRedirects(response, '/')
        self.user.refresh_from_db()
        self.assertFalse(self.user.check_password('correct-horse-battery'))
        self.assertTrue(self.user.check_password('fresh-mountain-river-99'))
        self.assertEqual(int(self.client.session['_auth_user_id']), self.user.pk)

    def test_change_password_rejects_wrong_current_same_or_weak_password(self):
        self.client.force_login(self.user)

        cases = [
            {
                'current_password': 'wrong-password',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'fresh-mountain-river-99',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'correct-horse-battery',
                'confirm_password': 'correct-horse-battery',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'does-not-match',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': '12345',
                'confirm_password': '12345',
            },
        ]

        for payload in cases:
            with self.subTest(payload=payload):
                response = self.client.post('/password/change/', payload)
                self.assertEqual(response.status_code, 400)
                self.user.refresh_from_db()
                self.assertTrue(self.user.check_password('correct-horse-battery'))


class ProductionReadinessTests(TestCase):
    def test_health_endpoint_reports_ok_and_handles_db_error(self):
        ok_response = self.client.get('/health/')

        self.assertEqual(ok_response.status_code, 200)
        self.assertEqual(ok_response.json(), {'status': 'ok', 'database': 'ok'})

        with patch('bookapp.views.connection.ensure_connection', side_effect=OperationalError('db down')):
            with self.assertLogs('bookapp', level='ERROR'):
                err_response = self.client.get('/health/')

        self.assertEqual(err_response.status_code, 503)
        self.assertEqual(
            err_response.json(),
            {'status': 'error', 'database': 'unavailable'},
        )

    def test_logging_configuration_and_auth_audit_logs_exclude_passwords(self):
        handlers = settings.LOGGING['handlers']
        self.assertEqual(Path(handlers['app_file']['filename']).name, 'booking.log')
        self.assertEqual(Path(handlers['error_file']['filename']).name, 'errors.log')
        self.assertTrue(Path(handlers['app_file']['filename']).parent.is_dir())

        with self.assertLogs('bookapp', level='WARNING') as captured:
            self.client.post(
                '/login/',
                {'identifier': 'unknown-user', 'password': 'super-secret-password'},
            )

        joined = '\n'.join(captured.output)
        self.assertIn('unknown-user', joined)
        self.assertNotIn('super-secret-password', joined)

    def test_env_helpers_parse_dotenv_booleans_and_lists(self):
        from Booking.settings import env_bool, env_list, load_dotenv

        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = Path(tmpdir) / '.env'
            env_file.write_text(
                '# comment line\n'
                '\n'
                'TEST_PROD_KEY="quoted-value"\n'
                'TEST_PROD_EXISTING=from-file\n',
                encoding='utf-8',
            )
            with patch.dict(os.environ, {'TEST_PROD_EXISTING': 'from-env'}, clear=False):
                os.environ.pop('TEST_PROD_KEY', None)
                load_dotenv(env_file)
                self.assertEqual(os.environ['TEST_PROD_KEY'], 'quoted-value')
                self.assertEqual(os.environ['TEST_PROD_EXISTING'], 'from-env')
                os.environ.pop('TEST_PROD_KEY', None)

        with patch.dict(os.environ, {'TEST_FLAG': 'true', 'TEST_HOSTS': 'a.example.com, b.example.com '}):
            self.assertTrue(env_bool('TEST_FLAG', default=False))
            self.assertFalse(env_bool('TEST_MISSING_FLAG', default=False))
            self.assertEqual(env_list('TEST_HOSTS'), ['a.example.com', 'b.example.com'])
            self.assertEqual(env_list('TEST_MISSING_LIST'), [])


class ApiAuthenticationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username='alice',
            email='alice@example.com',
            password='correct-horse-battery',
        )

    def _post_json(self, path, payload, client=None, headers=None):
        http = client or self.client
        return http.post(
            path,
            data=json.dumps(payload),
            content_type='application/json',
            **(headers or {}),
        )

    def test_api_csrf_returns_token_and_sets_cookie(self):
        response = self.client.get('/api/v1/auth/csrf/')

        self.assertEqual(response.status_code, 200)
        token = response.json().get('csrfToken')
        self.assertTrue(token)
        self.assertIn('csrftoken', response.cookies)

    def test_api_health_matches_health_endpoint(self):
        response = self.client.get('/api/v1/health/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok', 'database': 'ok'})

    def test_api_login_enforces_csrf_protection(self):
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_res = csrf_client.get('/api/v1/auth/csrf/')
        token = csrf_res.json()['csrfToken']

        missing = self._post_json(
            '/api/v1/auth/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
            client=csrf_client,
        )
        self.assertEqual(missing.status_code, 403)

        allowed = self._post_json(
            '/api/v1/auth/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
            client=csrf_client,
            headers={'HTTP_X_CSRFTOKEN': token},
        )
        self.assertEqual(allowed.status_code, 200)

    def test_api_login_username_email_and_remember_me(self):
        by_user = self._post_json(
            '/api/v1/auth/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )
        self.assertEqual(by_user.status_code, 200)
        data = by_user.json()
        self.assertEqual(
            data['user'],
            {
                'id': self.user.pk,
                'username': 'alice',
                'email': 'alice@example.com',
                'is_active': True,
            },
        )
        self.assertNotIn('password', data['user'])
        self.assertIn('greeting', data)
        self.assertTrue(self.client.session.get_expire_at_browser_close())

        self.client.logout()
        by_email = self._post_json(
            '/api/v1/auth/login/',
            {
                'identifier': 'ALICE@Example.com',
                'password': 'correct-horse-battery',
                'remember_me': True,
            },
        )
        self.assertEqual(by_email.status_code, 200)
        self.assertFalse(self.client.session.get_expire_at_browser_close())

    def test_api_login_rejects_malformed_types_and_invalid_credentials(self):
        bad_json = self.client.post(
            '/api/v1/auth/login/',
            data='{broken',
            content_type='application/json',
        )
        self.assertEqual(bad_json.status_code, 400)

        for payload in (
            [],
            {'identifier': 123, 'password': 'correct-horse-battery'},
            {'identifier': 'alice', 'password': 'correct-horse-battery', 'remember_me': 'false'},
            {'identifier': '   ', 'password': ''},
        ):
            with self.subTest(payload=payload):
                res = self._post_json('/api/v1/auth/login/', payload)
                self.assertEqual(res.status_code, 400)

        with self.assertLogs('bookapp', level='WARNING') as captured:
            wrong = self._post_json(
                '/api/v1/auth/login/',
                {'identifier': 'alice', 'password': 'super-secret-wrong'},
            )
        self.assertEqual(wrong.status_code, 401)
        self.assertNotIn('super-secret-wrong', '\n'.join(captured.output))

        self.user.is_active = False
        self.user.save(update_fields=['is_active'])
        inactive = self._post_json(
            '/api/v1/auth/login/',
            {'identifier': 'alice', 'password': 'correct-horse-battery'},
        )
        self.assertEqual(inactive.status_code, 401)

    def test_api_me_requires_auth_and_returns_user(self):
        anon = self.client.get('/api/v1/auth/me/')
        self.assertEqual(anon.status_code, 401)
        self.assertEqual(anon.json(), {'error': 'Authentication required.'})

        self.client.force_login(self.user)
        authed = self.client.get('/api/v1/auth/me/')
        self.assertEqual(authed.status_code, 200)
        body = authed.json()
        self.assertEqual(body['user']['username'], 'alice')
        self.assertNotIn('password', body['user'])
        self.assertIn('greeting', body)

    def test_api_register_creates_user_and_handles_conflicts_and_validation(self):
        created = self._post_json(
            '/api/v1/auth/register/',
            {
                'username': 'bob',
                'email': 'BOB@Example.COM',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )
        self.assertEqual(created.status_code, 201)
        body = created.json()
        self.assertEqual(body['user']['username'], 'bob')
        self.assertEqual(body['user']['email'], 'bob@example.com')
        self.assertNotIn('password', body['user'])
        self.assertEqual(int(self.client.session['_auth_user_id']), body['user']['id'])

        self.client.logout()
        dup_user = self._post_json(
            '/api/v1/auth/register/',
            {
                'username': 'ALICE',
                'email': 'new@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )
        self.assertEqual(dup_user.status_code, 409)

        dup_email = self._post_json(
            '/api/v1/auth/register/',
            {
                'username': 'alice2',
                'email': 'ALICE@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        )
        self.assertEqual(dup_email.status_code, 409)

        for payload in (
            {
                'username': 'carol',
                'email': 'not-an-email',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
            {
                'username': 'carol',
                'email': 'carol@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'mismatch-password-99',
            },
            {
                'username': 'carol',
                'email': 'carol@example.com',
                'password': '12345678',
                'confirm_password': '12345678',
            },
            {
                'username': 42,
                'email': 'carol@example.com',
                'password': 'solar-system-orbit-42',
                'confirm_password': 'solar-system-orbit-42',
            },
        ):
            with self.subTest(payload=payload):
                res = self._post_json('/api/v1/auth/register/', payload)
                self.assertEqual(res.status_code, 400)

    def test_api_change_password_and_session_preservation(self):
        unauth = self._post_json(
            '/api/v1/auth/password/change/',
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'fresh-mountain-river-99',
            },
        )
        self.assertEqual(unauth.status_code, 401)

        self.client.force_login(self.user)
        for bad_payload in (
            {
                'current_password': 'wrong-password',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'fresh-mountain-river-99',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'correct-horse-battery',
                'confirm_password': 'correct-horse-battery',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': '12345',
                'confirm_password': '12345',
            },
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'mismatch',
            },
        ):
            with self.subTest(bad_payload=bad_payload):
                res = self._post_json('/api/v1/auth/password/change/', bad_payload)
                self.assertEqual(res.status_code, 400)

        ok = self._post_json(
            '/api/v1/auth/password/change/',
            {
                'current_password': 'correct-horse-battery',
                'new_password': 'fresh-mountain-river-99',
                'confirm_password': 'fresh-mountain-river-99',
            },
        )
        self.assertEqual(ok.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password('fresh-mountain-river-99'))
        self.assertEqual(self.client.get('/api/v1/auth/me/').status_code, 200)

    def test_api_logout_clears_session_and_rejects_get(self):
        self.client.force_login(self.user)

        get_res = self.client.get('/api/v1/auth/logout/')
        self.assertEqual(get_res.status_code, 405)

        post_res = self._post_json('/api/v1/auth/logout/', {})
        self.assertEqual(post_res.status_code, 200)
        self.assertEqual(self.client.get('/api/v1/auth/me/').status_code, 401)
