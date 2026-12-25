import httpx

from checkin import execute_check_in, get_user_info
from utils.config import ProviderConfig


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
