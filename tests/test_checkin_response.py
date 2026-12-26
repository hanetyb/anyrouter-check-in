import asyncio
import json

import httpx

import checkin
from checkin import CheckinResult, _check_in_in_browser, execute_check_in, get_user_info, parse_user_info_response
from utils.config import NEW_API_CHECKIN_PATH, AccountConfig, AppConfig, ProviderConfig, load_accounts_config


def _client(body: str, content_type: str, status: int = 200) -> httpx.Client:
	def handler(request):
		return httpx.Response(status, text=body, headers={'Content-Type': content_type})

	return httpx.Client(transport=httpx.MockTransport(handler))


def _provider(sign_in_path='/api/user/sign_in') -> ProviderConfig:
	return ProviderConfig(name='example', domain='https://example.com', sign_in_path=sign_in_path)


def test_html_200_from_sign_in_endpoint_is_not_a_success():
	# A WAF challenge page or SPA shell may contain the word "success"; it is not a check-in.
	client = _client('<html><script>success</script></html>', 'text/html')

	assert execute_check_in(client, 'Account 1', _provider(), {}) is False


def test_plain_text_200_from_sign_in_endpoint_is_not_a_success():
	client = _client('success', 'text/plain')

	assert execute_check_in(client, 'Account 1', _provider(), {}) is False


def test_json_success_from_sign_in_endpoint_is_a_success():
	client = _client('{"success": true, "message": "ok"}', 'application/json')

	assert execute_check_in(client, 'Account 1', _provider(), {}) is True


def test_json_already_checked_is_a_success():
	client = _client('{"success": false, "message": "\u4eca\u5929\u5df2\u7b7e\u5230"}', 'application/json')

	assert execute_check_in(client, 'Account 1', _provider(), {}) is True


def test_html_200_from_user_info_is_reported_as_waf_not_json_error():
	client = _client('<html>success</html>', 'text/html; charset=utf-8')

	result = get_user_info(client, {}, 'https://example.com/api/user/self')

	assert result['success'] is False
	assert 'HTML instead of JSON' in result['error']


def test_non_json_200_from_user_info_is_reported_clearly():
	client = _client('not json', 'text/plain')

	result = get_user_info(client, {}, 'https://example.com/api/user/self')

	assert result['success'] is False
	assert 'non-JSON body' in result['error']


def test_json_user_info_returns_balance():
	client = _client('{"success": true, "data": {"quota": 50000000, "used_quota": 2500000}}', 'application/json')

	result = get_user_info(client, {}, 'https://example.com/api/user/self')

	assert result['success'] is True
	assert result['quota'] == 100.0
	assert result['used_quota'] == 5.0


def test_user_info_rejection_reports_server_message():
	result = parse_user_info_response(200, 'application/json', '{"success": false, "message": "not allowed"}')

	assert result == {'success': False, 'error': 'Failed to get user info: not allowed'}


def test_builtin_agentrouter_uses_new_api_checkin_endpoint(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	provider = AppConfig.load_from_env().providers['agentrouter']

	assert provider.sign_in_path == NEW_API_CHECKIN_PATH
	assert provider.waf_cookie_names == ['acw_tc']


class _FakePage:
	pass


def _fake_browser_api(responses: list[dict]):
	calls: list[tuple[str, str]] = []

	async def fake(page, url, method='GET', headers=None, **kwargs):
		calls.append((method, url))
		return responses.pop(0)

	return fake, calls


def _browser_payload(status: int, payload: dict) -> dict:
	return {'status': status, 'contentType': 'application/json', 'body': json.dumps(payload)}


def test_browser_checkin_awards_when_not_checked(monkeypatch):
	fake, calls = _fake_browser_api(
		[
			_browser_payload(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': False}}}),
			_browser_payload(200, {'success': True, 'data': {'checkin_date': '2026-12-25', 'quota_awarded': 12500000}}),
		]
	)
	monkeypatch.setattr(checkin, '_browser_api', fake)
	provider = ProviderConfig(name='p', domain='https://example.com', sign_in_path=NEW_API_CHECKIN_PATH)

	result = asyncio.run(
		_check_in_in_browser(_FakePage(), provider, 'https://example.com', {'Accept': 'application/json'})
	)

	assert result.state == 'awarded'
	assert '12500000' in result.message
	assert calls == [('GET', 'https://example.com/api/user/checkin'), ('POST', 'https://example.com/api/user/checkin')]


def test_browser_checkin_does_not_post_when_already_checked(monkeypatch):
	fake, calls = _fake_browser_api(
		[_browser_payload(200, {'success': True, 'data': {'enabled': True, 'stats': {'checked_in_today': True}}})]
	)
	monkeypatch.setattr(checkin, '_browser_api', fake)
	provider = ProviderConfig(name='p', domain='https://example.com', sign_in_path=NEW_API_CHECKIN_PATH)

	result = asyncio.run(_check_in_in_browser(_FakePage(), provider, 'https://example.com', {}))

	assert result.state == 'already_checked'
	assert result.success
	assert [method for method, _ in calls] == ['GET']


def test_browser_checkin_reports_disabled_feature_without_posting(monkeypatch):
	fake, calls = _fake_browser_api([_browser_payload(200, {'success': True, 'data': {'enabled': False}})])
	monkeypatch.setattr(checkin, '_browser_api', fake)
	provider = ProviderConfig(name='p', domain='https://example.com', sign_in_path=NEW_API_CHECKIN_PATH)

	result = asyncio.run(_check_in_in_browser(_FakePage(), provider, 'https://example.com', {}))

	assert result.state == 'failed'
	assert '未启用' in result.message
	assert [method for method, _ in calls] == ['GET']


def test_browser_checkin_supports_legacy_sign_in_endpoint(monkeypatch):
	fake, calls = _fake_browser_api([_browser_payload(200, {'success': True})])
	monkeypatch.setattr(checkin, '_browser_api', fake)
	provider = ProviderConfig(name='p', domain='https://example.com', sign_in_path='/api/user/sign_in')

	result = asyncio.run(_check_in_in_browser(_FakePage(), provider, 'https://example.com', {}))

	assert result.state == 'confirmed'
	assert calls == [('POST', 'https://example.com/api/user/sign_in')]


def test_check_in_account_retries_in_browser_when_waf_blocks_api(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	account = AccountConfig(cookies={'session': 'sid', 'new-api-user': '1'}, api_user='1', provider='agentrouter')

	async def fake_prepare(_account_name, _provider, user_cookies):
		return {'acw_tc': 'waf', **user_cookies}

	waf_error = {
		'success': False,
		'error': 'Failed to get user info: HTTP 200 returned HTML instead of JSON (WAF challenge page?)',
	}
	monkeypatch.setattr(checkin, 'prepare_cookies', fake_prepare)
	monkeypatch.setattr(checkin, 'run_check_in_requests', lambda *args, **kwargs: (False, waf_error, None))
	captured: dict = {}

	async def fake_browser(account_name, provider_config, user_cookies, *, api_user=None, token=None, page=None):
		captured.update(
			account_name=account_name, provider=provider_config.name, cookies=user_cookies, api_user=api_user
		)
		assert page is None  # prepare_cookies returned plain cookies, so no page can be reused
		return (
			True,
			{'success': True, 'quota': 1.0, 'used_quota': 0.0},
			{'success': True, 'quota': 26.0, 'used_quota': 0.0, 'new_api_checkin': CheckinResult('awarded', 'ok')},
		)

	monkeypatch.setattr(checkin, 'run_check_in_with_browser', fake_browser)

	success, _before, after = asyncio.run(checkin.check_in_account(account, 0, AppConfig.load_from_env()))

	assert success is True
	assert after['new_api_checkin'].state == 'awarded'
	assert captured['provider'] == 'agentrouter'
	assert captured['api_user'] == '1'
	assert captured['cookies'] == {'session': 'sid', 'new-api-user': '1'}


def test_check_in_account_keeps_http_result_when_waf_is_not_involved(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	account = AccountConfig(cookies={'session': 'sid'}, api_user='1', provider='agentrouter')

	async def fake_prepare(_account_name, _provider, user_cookies):
		return {'acw_tc': 'waf', **user_cookies}

	async def unexpected(*args, **kwargs):
		raise AssertionError('browser retry must not run')

	monkeypatch.setattr(checkin, 'prepare_cookies', fake_prepare)
	monkeypatch.setattr(
		checkin, 'run_check_in_requests', lambda *args, **kwargs: (False, {'success': False, 'error': 'HTTP 401'}, None)
	)
	monkeypatch.setattr(checkin, 'run_check_in_with_browser', unexpected)

	success, before, _after = asyncio.run(checkin.check_in_account(account, 0, AppConfig.load_from_env()))

	assert success is False
	assert before['error'] == 'HTTP 401'


def test_cookie_matches_host():
	assert checkin._cookie_matches_host({'domain': 'agentrouter.org'}, 'agentrouter.org')
	assert checkin._cookie_matches_host({'domain': '.agentrouter.org'}, 'agentrouter.org')
	assert checkin._cookie_matches_host({'domain': ''}, 'agentrouter.org')
	assert not checkin._cookie_matches_host({'domain': 'github.com'}, 'agentrouter.org')


def test_check_in_account_closes_the_kept_open_browser(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	account = AccountConfig(cookies={'session': 'sid'}, api_user='1', provider='agentrouter')
	closed: list[str] = []

	class _FakeBrowser:
		async def close(self):
			closed.append('closed')

	class _FakePage:
		url = 'https://agentrouter.org/login'

	prepared = checkin.PreparedCookies({'acw_tc': 'waf', 'session': 'sid'}, browser=_FakeBrowser(), page=_FakePage())

	async def fake_prepare(_account_name, _provider, user_cookies):
		return checkin.PreparedCookies(dict(prepared), browser=prepared.browser, page=prepared.page)

	async def fake_browser(account_name, provider_config, user_cookies, *, api_user=None, token=None, page=None):
		assert page is prepared.page
		return True, {'success': True, 'quota': 1.0, 'used_quota': 0.0}, None

	monkeypatch.setattr(checkin, 'prepare_cookies', fake_prepare)
	monkeypatch.setattr(
		checkin,
		'run_check_in_requests',
		lambda *args, **kwargs: (
			False,
			{'success': False, 'error': 'HTML instead of JSON (WAF challenge page?)'},
			None,
		),
	)
	monkeypatch.setattr(checkin, 'run_check_in_with_browser', fake_browser)

	success, _before, _after = asyncio.run(checkin.check_in_account(account, 0, AppConfig.load_from_env()))

	assert success is True
	assert closed == ['closed']


def test_github_oauth_account_needs_no_cookies_or_api_user(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps([{'name': 'gh', 'provider': 'agentrouter', 'github_oauth': True}]),
	)

	accounts = load_accounts_config()

	assert accounts is not None and len(accounts) == 1
	assert accounts[0].has_github_oauth() is True
	assert accounts[0].api_user is None
