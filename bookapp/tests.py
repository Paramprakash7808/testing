from django.contrib.auth import get_user_model
from django.test import TestCase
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
