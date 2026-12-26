#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime
from urllib.parse import urlsplit

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

import httpx
from cloakbrowser import launch_async
from dotenv import load_dotenv

from utils.browser import (
	BrowserAuthCapture,
	BrowserLoginResult,
	_is_console_url,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_login,
	wait_for_logged_in,
	wait_for_waf_ready,
)
from utils.config import NEW_API_CHECKIN_PATH, AccountConfig, AppConfig, load_accounts_config, parse_cookies
from utils.debug import debug_print, is_debug_enabled
from utils.newapi import (
	NEW_API_AUTH_REFRESH_PATH,
	NEW_API_REFRESH_COOKIE_NAME,
	CheckinResult,
	_read_award,
	_read_response,
	_status_from_response,
	exchange_refresh_cookie,
	execute_new_api_checkin,
)
from utils.notify import notify
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()

# Self-hosted runners wipe the working directory before every job; keep the hash outside the repo.
BALANCE_HASH_FILE = os.getenv('CHECKIN_BALANCE_HASH_FILE', '').strip() or 'balance_hash.txt'


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


class PreparedCookies(dict):
	"""WAF cookies plus the browser page that already passed the WAF.

	The page is kept open so that an in-browser retry does not have to launch a second
	browser (which can hang on CI). The caller is responsible for closing it.
	"""

	def __init__(self, cookies: dict, *, browser=None, page=None):
		super().__init__(cookies)
		self.browser = browser
		self.page = page


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
	user_cookies: dict | None = None,
):
	"""使用浏览器获取 WAF cookies；传入 user_cookies 时保持浏览器打开以便页面内重试"""
	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy
	browser = await launch_async(**launch_kwargs)

	try:
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()
		host = urlsplit(login_url).hostname or ''

		# Forward every cookie the site set (e.g. acw_sc__v2 computed by the WAF challenge),
		# not only the configured names; the required names are still validated below.
		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name and cookie_value is not None and _cookie_matches_host(cookie, host):
				waf_cookies[cookie_name] = cookie_value
		debug_print(f'[DEBUG] {account_name}: Browser cookies: {sorted(waf_cookies)}')

		print(
			f'[INFO] {account_name}: Got {sum(1 for c in required_cookies if c in waf_cookies)}/{len(required_cookies)} WAF cookies'
		)

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			await browser.close()
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		if user_cookies:
			print(f'[INFO] {account_name}: Keeping the browser open for a possible in-browser retry')
			return PreparedCookies(waf_cookies, browser=browser, page=page)
		await browser.close()
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		await browser.close()
		return None


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
) -> BrowserLoginResult | None:
	"""使用邮箱密码通过浏览器登录，返回 cookies 与拦截到的 api user id。"""
	print(f'[PROCESSING] {account_name}: Logging in with email/password...')

	domain = provider_config.domain.rstrip('/')
	login_url = f'{domain}{provider_config.login_path}'
	console_url = f'{domain}{provider_config.console_path}'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	capture = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		await navigate_login_page(
			page,
			login_url,
			timeout_ms,
			provider=provider_name,
			account_name=account_name,
		)

		# 预热阶段的会话不能用于验证随后提交的账号。
		capture = BrowserAuthCapture(page, console_url, provider_config.user_info_path)
		if not await is_logged_in(page, console_url):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing email login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
				capture=capture,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		user_profile = await verify_browser_login(page, console_url, timeout_ms, capture=capture)
		if not user_profile:
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - user session not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated')
			return None

		profile_email = user_profile.get('email')
		if (
			isinstance(profile_email, str)
			and profile_email
			and '@' in email
			and profile_email.casefold() != email.casefold()
		):
			print(f'[FAILED] {account_name}: Browser session belongs to a different account')
			return None

		cookie_urls = [f'{domain}{provider_config.user_info_path}', f'{domain}{NEW_API_AUTH_REFRESH_PATH}']
		if provider_config.sign_in_path:
			cookie_urls.append(f'{domain}{provider_config.sign_in_path}')
		cookies = await context.cookies(cookie_urls)
		if capture.login_rejected:
			return None
		all_cookies = {
			cookie['name']: cookie['value'] for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None
		access_token = capture.access_token

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if access_token:
			success_msg += ' + access_token'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		return BrowserLoginResult(cookies=all_cookies, api_user=api_user, access_token=access_token)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error')
		return None
	finally:
		if capture is not None:
			capture.detach()
		await context.close()


async def _click_github_login(page, account_name: str) -> bool:
	"""点击登录页上的 GitHub 登录按钮。"""
	for locator in (
		page.get_by_role('button', name=re.compile('github', re.IGNORECASE)),
		page.locator('button:has-text("GitHub")'),
		page.get_by_text(re.compile('^\\s*GitHub\\s*$', re.IGNORECASE)),
	):
		try:
			if await locator.count() and await locator.first.is_visible():
				await locator.first.click()
				return True
		except Exception:  # nosec B112
			continue
	print(f'[FAILED] {account_name}: GitHub login button not found on the login page')
	return False


async def _confirm_github_oauth(popup) -> bool:
	"""GitHub 授权确认页：点击 Authorize 按钮（仅点击一次）。"""
	for locator in (
		popup.get_by_role('button', name=re.compile('authorize', re.IGNORECASE)),
		popup.locator('button[name="authorize"]'),
		popup.locator('button:has-text("Authorize")'),
	):
		try:
			if await locator.count() and await locator.first.is_visible():
				await locator.first.click()
				return True
		except Exception:  # nosec B112
			continue
	return False


async def _read_balance_with_cookies(account, provider_config) -> dict | None:
	"""用配置里已有的 session 先读一次余额（作为重新登录前的基准）。"""
	cookies = parse_cookies(account.cookies)
	api_user = account.api_user
	if not cookies or not api_user:
		return None
	try:
		with httpx.Client(timeout=30.0) as client:
			client.cookies.update(cookies)
			return get_user_info(
				client,
				{'Accept': 'application/json', provider_config.api_user_key: str(api_user)},
				f'{provider_config.domain.rstrip("/")}{provider_config.user_info_path}',
			)
	except Exception as e:  # nosec B110
		debug_print(f'[DEBUG] Pre-login balance unavailable: {e}')
		return None


async def login_with_github_oauth(account_name: str, provider_config, provider_name: str) -> BrowserLoginResult | None:
	"""通过 GitHub OAuth 重新登录一次（AgentRouter 的每日签到就是重新登录）。

	GitHub 的登录状态保存在持久化浏览器配置中：首次需要在可见窗口里手动登录 GitHub，
	之后每次运行都能无人值守地重新完成 OAuth。
	"""
	print(f'[PROCESSING] {account_name}: Logging in with GitHub OAuth (daily check-in = re-login)...')

	domain = provider_config.domain.rstrip('/')
	login_url = f'{domain}{provider_config.login_path}'
	console_url = f'{domain}{provider_config.console_path}'
	settings = load_browser_login_settings(account_name, provider_name, persist_profile=True)
	timeout_ms = settings.wait_timeout_ms
	debug_print(f'[INFO] {account_name}: OAuth browser profile={settings.profile_dir}, headless={settings.headless}')

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	capture = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)
		capture = BrowserAuthCapture(page, console_url, provider_config.user_info_path)

		# 站点按“登录”发放奖励，必须先退出已有会话再重新登录。
		if await has_session_cookie(page):
			print(f'[INFO] {account_name}: Logging out the existing session before re-login')
			try:
				await page.goto(
					f'{domain}/api/user/logout', wait_until='domcontentloaded', timeout=min(timeout_ms, 30_000)
				)
			except Exception as exc:  # nosec B110
				debug_print(f'[DEBUG] {account_name}: Logout request: {exc}')
			await context.clear_cookies(name='session')

		await navigate_login_page(page, login_url, timeout_ms, provider=provider_name, account_name=account_name)
		if not await is_logged_in(page, console_url):
			# 站点把 GitHub OAuth 放在弹出窗口里完成；授权成功后弹出窗口回到控制台（或自行关闭），
			# 会话 cookie 写入同一个浏览器上下文，这里再让主窗口进入控制台完成验证。
			popup = None

			def _on_popup(opened):
				nonlocal popup
				popup = opened

			page.on('popup', _on_popup)
			if not await _click_github_login(page, account_name):
				await save_login_screenshot(page, provider_name, account_name, 'github-button-missing')
				return None
			deadline = time.monotonic() + timeout_ms / 1000
			confirmed = False
			while time.monotonic() < deadline:
				if await is_logged_in(page, console_url):
					break
				if popup is not None and (popup.is_closed() or _is_console_url(popup.url, console_url)):
					debug_print(f'[DEBUG] {account_name}: Pop-up finished at {popup.url}')
					print(f'[INFO] {account_name}: GitHub authorization completed in the pop-up window')
					break
				if popup is not None and not confirmed and '/login/oauth/authorize' in urlsplit(popup.url).path:
					# GitHub may show the consent page for the app; confirm it once.
					if await _confirm_github_oauth(popup):
						confirmed = True
				await asyncio.sleep(1)
			else:
				if popup is not None:
					debug_print(f'[DEBUG] {account_name}: Pop-up still open at {popup.url}')
			if popup is not None and not popup.is_closed():
				try:
					await popup.close()
				except Exception:  # nosec B110
					pass
			page.remove_listener('popup', _on_popup)
			if not await is_logged_in(page, console_url):
				# The callback in the pop-up already stored the session cookie in this browser
				# context; drop any stale capture state and let the main page enter the console.
				capture.detach()
				capture = BrowserAuthCapture(page, console_url, provider_config.user_info_path)
				try:
					await page.goto(console_url, wait_until='load', timeout=min(timeout_ms, 60_000))
				except Exception as exc:  # nosec B110
					debug_print(f'[DEBUG] {account_name}: Console navigation after OAuth: {exc}')
			if not await wait_for_logged_in(page, min(timeout_ms, 30_000), capture=capture):
				print(f'[FAILED] {account_name}: GitHub OAuth did not return to the console within {timeout_ms}ms')
				print(
					f'[HINT] {account_name}: If GitHub asked you to log in, run once with CHECKIN_HEADLESS=false '
					'and finish the GitHub login in the browser window; the profile keeps you logged in afterwards'
				)
				await save_login_screenshot(page, provider_name, account_name, 'github-oauth-timeout')
				return None

		user_profile = await verify_browser_login(page, console_url, timeout_ms, capture=capture)
		if not user_profile:
			print(f'[FAILED] {account_name}: GitHub OAuth login failed - user session not verified')
			await save_login_screenshot(page, provider_name, account_name, 'github-oauth-not-verified')
			return None

		cookie_urls = [f'{domain}{provider_config.user_info_path}', f'{domain}{NEW_API_AUTH_REFRESH_PATH}']
		cookies = await context.cookies(cookie_urls)
		all_cookies = {
			cookie['name']: cookie['value'] for cookie in cookies if cookie.get('name') and cookie.get('value')
		}
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None
		print(f'[SUCCESS] {account_name}: GitHub OAuth login successful, got {len(all_cookies)} cookies')
		return BrowserLoginResult(cookies=all_cookies, api_user=api_user, access_token=capture.access_token)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during GitHub OAuth login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'github-oauth-error')
		return None
	finally:
		if capture is not None:
			capture.detach()
		await context.close()


WAF_BLOCKED_MARKER = 'WAF challenge page'


def parse_user_info_response(status: int, content_type: str, body: str) -> dict:
	"""解析 /api/user/self 的响应（HTTP 客户端与浏览器内请求共用）。"""
	if status != 200:
		return {'success': False, 'error': f'Failed to get user info: HTTP {status}'}
	# A 200 with an HTML body is a WAF challenge page or the SPA shell, not the API.
	mime = content_type.partition(';')[0].strip().lower()
	if mime in ('text/html', 'application/xhtml+xml'):
		return {
			'success': False,
			'error': f'Failed to get user info: HTTP 200 returned HTML instead of JSON ({WAF_BLOCKED_MARKER}?)',
		}
	try:
		data = json.loads(body)
	except ValueError:
		return {
			'success': False,
			'error': f'Failed to get user info: HTTP 200 returned a non-JSON body ({WAF_BLOCKED_MARKER}?)',
		}
	if not isinstance(data, dict) or not data.get('success'):
		message = data.get('message') if isinstance(data, dict) else None
		return {'success': False, 'error': f'Failed to get user info: {message or "request rejected"}'}
	user_data = data.get('data') or {}
	quota = round(user_data.get('quota', 0) / 500000, 2)
	used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
	return {
		'success': True,
		'quota': quota,
		'used_quota': used_quota,
		'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
	}


def waf_blocked(user_info: dict | None) -> bool:
	"""判断用户信息请求是否被 WAF 的 HTML 拦截页挡回。"""
	return isinstance(user_info, dict) and WAF_BLOCKED_MARKER in str(user_info.get('error', ''))


def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)
		return parse_user_info_response(response.status_code, response.headers.get('Content-Type', ''), response.text)
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


def _cookie_matches_host(cookie: dict, host: str) -> bool:
	domain = str(cookie.get('domain', '')).lstrip('.')
	return not domain or not host or host == domain or host.endswith('.' + domain)


async def _browser_api(
	page, url: str, method: str = 'GET', headers: dict | None = None, *, account_name: str = ''
) -> dict:
	"""用页面导航访问 API，返回 {status, contentType, body}（带超时，避免卡死）。

	WAF 会拦住页面内发起的 fetch，但导航请求走浏览器完整网络栈，WAF 的 JS 挑战能自动完成；
	通过 route 为导航请求补上 New-Api-User 等请求头。
	"""
	extra = {k: str(v) for k, v in (headers or {}).items()}

	async def handler(route, request):
		merged = {**request.headers, **extra}
		merged.pop('content-length', None)
		if method == 'POST':
			await route.continue_(headers=merged, method='POST', post_data='')
		else:
			await route.continue_(headers=merged)

	await page.route(url, handler)
	try:
		response = await asyncio.wait_for(page.goto(url, wait_until='commit', timeout=60_000), timeout=75)
		content_type = response.headers.get('content-type', '')
		body = await asyncio.wait_for(response.text(), timeout=60)
		if 'text/html' in content_type.lower():
			title = await page.title()
			print(f'[WARN] WAF challenge page received for {url} (title: {title!r}, {len(body)} bytes)')
			debug_print(f'[DEBUG] Challenge page body: {" ".join(body.split())[:700]}')
			await save_login_screenshot(page, 'waf', account_name or 'account', 'challenge')
			# The WAF answered with its JS challenge page. The browser executes it and reloads
			# the same URL; wait for the final document to become the JSON body.
			deadline = time.monotonic() + 90
			while time.monotonic() < deadline:
				await asyncio.sleep(1.5)
				text = await page.evaluate('document.body ? document.body.innerText : ""')
				if text and text.strip().startswith('{'):
					debug_print('[DEBUG] WAF challenge passed after reload, got JSON document')
					return {'status': 200, 'contentType': 'application/json', 'body': text.strip()}
			print('[WARN] WAF challenge page did not resolve to a JSON document within 90s')
		return {'status': response.status, 'contentType': content_type, 'body': body}
	finally:
		await page.unroute(url, handler)


async def close_prepared_browser(prepared) -> None:
	browser = getattr(prepared, 'browser', None)
	if browser is not None:
		prepared.browser = None
		prepared.page = None
		try:
			await browser.close()
		except Exception as e:  # nosec B110
			debug_print(f'[DEBUG] Error while closing the WAF browser: {e}')


def _response_from_browser(payload: dict) -> httpx.Response:
	return httpx.Response(
		payload.get('status', 0),
		headers={'Content-Type': payload.get('contentType', '')},
		text=payload.get('body', ''),
	)


def _user_info_from_browser(payload: dict) -> dict:
	return parse_user_info_response(payload.get('status', 0), payload.get('contentType', ''), payload.get('body', ''))


async def _check_in_in_browser(
	page, provider_config, domain: str, headers: dict, account_name: str = ''
) -> CheckinResult:
	"""与 execute_new_api_checkin / execute_check_in 等价，但请求从页面内发出。"""
	url = f'{domain}{provider_config.sign_in_path}'
	if provider_config.sign_in_path != NEW_API_CHECKIN_PATH:
		response = _response_from_browser(
			await _browser_api(
				page, url, 'POST', {**headers, 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
			)
		)
		if response.status_code != 200:
			return CheckinResult('failed', f'HTTP {response.status_code}')
		try:
			result = response.json()
		except ValueError:
			return CheckinResult('failed', '签到接口返回了非 JSON 响应')
		if not isinstance(result, dict):
			return CheckinResult('failed', '签到接口返回了无法识别的结果')
		if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
			return CheckinResult('confirmed', '签到接口返回成功')
		error_msg = str(result.get('msg', result.get('message', 'Unknown error'))).lower()
		if any(
			keyword in error_msg for keyword in ('已经签到', '已签到', '重复签到', 'already checked', 'already signed')
		):
			return CheckinResult('already_checked', '今日已签到')
		return CheckinResult('failed', f'签到接口返回业务失败: {error_msg[:80]}')

	checked, reason = _status_from_response(
		_response_from_browser(await _browser_api(page, url, 'GET', headers, account_name=account_name))
	)
	if checked is None:
		return CheckinResult('failed', f'预检失败，未发送签到请求。{reason}')
	if checked:
		return CheckinResult('already_checked', '今日已签到')
	payload, reason = _read_response(
		_response_from_browser(await _browser_api(page, url, 'POST', headers, account_name=account_name))
	)
	if payload is not None:
		award = _read_award(payload)
		if award is not None:
			day, quota = award
			return CheckinResult('awarded', f'{day} 签到成功，获得 {quota} 额度')
		reason = '提交响应缺少有效的签到日期或奖励'
	checked, read_reason = _status_from_response(
		_response_from_browser(await _browser_api(page, url, 'GET', headers, account_name=account_name))
	)
	if checked:
		return CheckinResult('confirmed', '已确认今日签到，无法确认本次提交是否发放奖励')
	if checked is None:
		return CheckinResult('failed', f'{reason}。复查失败，签到结果未知。{read_reason}')
	return CheckinResult('failed', f'{reason}。复查显示今日尚未签到')


async def run_check_in_with_browser(
	account_name: str,
	provider_config,
	user_cookies: dict,
	*,
	api_user: str | None = None,
	token: str | None = None,
	page=None,
) -> tuple[bool, dict | None, dict | None]:
	"""直连 API 被 WAF 挡回时，在已通过 WAF 的浏览器里重做一遍查询与签到。

	`page` 可以传入获取 WAF cookies 时已经打开并通过 WAF 的页面，避免再启动一个浏览器。
	"""
	print(f'[PROCESSING] {account_name}: Retrying inside the browser to pass the WAF...')
	browser = None
	owns_browser = page is None
	try:
		if page is None:
			launch_kwargs: dict = {'headless': True}
			proxy = get_playwright_proxy(use_proxy=provider_config.use_proxy)
			if proxy:
				launch_kwargs['proxy'] = proxy
			browser = await launch_async(**launch_kwargs)
			page = await browser.new_page()
			await prepare_browser_page(page)
			login_url = f'{provider_config.domain}{provider_config.login_path}'
			await page.goto(login_url, wait_until='domcontentloaded')
			await wait_for_waf_ready(page)
		else:
			login_url = page.url or f'{provider_config.domain}{provider_config.login_path}'
		print(f'[INFO] {account_name}: Browser ready, calling the API from inside the page')
		if user_cookies:
			parts = urlsplit(login_url)
			origin = f'{parts.scheme}://{parts.netloc}'
			await page.context.add_cookies(
				[
					{'name': name, 'value': str(value), 'url': origin}
					for name, value in user_cookies.items()
					if value is not None
				]
			)
		headers = {'Accept': 'application/json'}
		if api_user and not token:
			headers[provider_config.api_user_key] = str(api_user)
		if token:
			headers['Authorization'] = f'Bearer {token}'

		domain = provider_config.domain.rstrip('/')
		user_info_url = f'{domain}{provider_config.user_info_path}'
		user_info_before = _user_info_from_browser(
			await _browser_api(page, user_info_url, headers=headers, account_name=account_name)
		)
		print(f'[INFO] {account_name}: In-browser user info status: {user_info_before.get("success")}')
		if user_info_before.get('success'):
			print(user_info_before['display'])
		else:
			print(user_info_before.get('error', 'Unknown error'))
		if not user_info_before.get('success'):
			return False, user_info_before, None

		new_api_checkin = None
		success = True
		if provider_config.sign_in_path:
			new_api_checkin = await _check_in_in_browser(page, provider_config, domain, headers, account_name)
			level = 'SUCCESS' if new_api_checkin.success else 'FAILED'
			print(f'[{level}] {account_name}: {new_api_checkin.message}')
			success = new_api_checkin.success
		else:
			print(f'[INFO] {account_name}: Provider has no check-in endpoint, balance read only')

		user_info_after = user_info_before
		if new_api_checkin and new_api_checkin.state in ('awarded', 'confirmed'):
			user_info_after = _user_info_from_browser(
				await _browser_api(page, user_info_url, headers=headers, account_name=account_name)
			)
		return success, user_info_before, {**(user_info_after or {}), 'new_api_checkin': new_api_checkin}
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser check-in failed: {type(e).__name__}: {str(e)[:120]}')
		return False, None, None
	finally:
		if owns_browser and browser is not None:
			await browser.close()


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_browser(
			account_name,
			login_url,
			provider_config.waf_cookie_names,
			use_proxy=provider_config.use_proxy,
			user_cookies=user_cookies,
		)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def execute_check_in(client, account_name: str, provider_config, headers: dict):
	"""执行签到请求"""
	print(f'[NETWORK] {account_name}: Executing check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	if response.status_code == 200:
		try:
			result = response.json()
			if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
				print(f'[SUCCESS] {account_name}: Check-in successful!')
				return True
			else:
				error_msg = result.get('msg', result.get('message', 'Unknown error'))
				already_checked_keywords = ['已经签到', '已签到', '重复签到', 'already checked', 'already signed']
				if any(keyword in error_msg.lower() for keyword in already_checked_keywords):
					print(f'[SUCCESS] {account_name}: Already checked in today')
					return True
				print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
				return False
		except json.JSONDecodeError:
			# HTTP 200 with a non-JSON body is a WAF challenge page or the SPA shell
			# (e.g. when the sign-in endpoint does not exist). It never proves a check-in,
			# so do not treat the word "success" in the body as a successful check-in.
			print(f'[FAILED] {account_name}: Check-in failed - Invalid response format (non-JSON HTTP 200 response)')
			debug_print(f'[DEBUG] {account_name}: Response body: {" ".join(response.text.split())[:200]}')
			return False
	else:
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
		if response.status_code == 401:
			print('HINT: 访问令牌无效或已过期，请在站点「设置 -> 访问令牌」重新生成（需 wallet:write 权限）')
		elif response.status_code == 404:
			print(f'HINT: 签到端点 {sign_in_url} 不存在，站点可能已更改 API 路径（新版 new-api 为 /api/user/checkin）')
		return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	# 访问令牌优先（不依赖浏览器会话，不受 session 过期影响）
	all_cookies: dict | None = None
	user_cookies: dict = {}
	pre_login_info: dict | None = None
	resolved_api_user: str | None = None
	resolved_access_token: str | None = None
	auth_method = None
	if account.has_access_token():
		print(f'[INFO] {account_name}: Attempting access token login (priority)...')
		auth_method = 'access token'
		# ESA/Tengine WAF 对无 WAF cookie 的请求一律返回 200 HTML 拦截页（x-tengine-error:
		# denied by http_custom），与是否携带 Authorization 无关，因此 PAT 路径同样必须先过
		# WAF（prepare_cookies 内部按 needs_waf_cookies 决定是否启动浏览器）。
		waf_cookies = await prepare_cookies(account_name, provider_config, {})
		if waf_cookies is None:
			return False, None, None
		all_cookies = waf_cookies
	elif account.has_github_oauth():
		print(f'[INFO] {account_name}: Attempting GitHub OAuth re-login (daily check-in)...')
		pre_login_info = await _read_balance_with_cookies(account, provider_config)
		if pre_login_info and pre_login_info.get('success'):
			print(f'[INFO] {account_name}: Balance before re-login: {pre_login_info["display"]}')
		login_result = await login_with_github_oauth(account_name, provider_config, account.provider)
		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			resolved_access_token = login_result.access_token
			auth_method = 'github oauth'
		else:
			print(f'[FAILED] {account_name}: GitHub OAuth re-login failed')
			return False, pre_login_info, None
	elif account.has_login_credentials():
		print(f'[INFO] {account_name}: Attempting email/password login (priority)...')
		assert account.email is not None and account.password is not None
		login_result = await login_with_credentials(
			account_name,
			provider_config,
			account.provider,
			account.email,
			account.password,
		)
		if login_result:
			all_cookies = login_result.cookies
			resolved_api_user = login_result.api_user
			resolved_access_token = login_result.access_token
			auth_method = 'email/password'
		else:
			print(f'[FAILED] {account_name}: Email/password login failed, will not use stale session cookies')
			return False, None, None
	else:
		user_cookies = parse_cookies(account.cookies)
		if not user_cookies:
			print(f'[FAILED] {account_name}: Invalid configuration format')
			return False, None, None
		all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
		auth_method = 'session cookies'

	# An empty cookie jar is valid for token-only accounts; None means preparation failed.
	token = account.token or resolved_access_token
	if all_cookies is None or (not all_cookies and not token):
		return False, None, None

	print(f'[AUTH] {account_name}: Using auth method -> {auth_method}')

	try:
		result = run_check_in_requests(
			all_cookies,
			account,
			account_name,
			provider_config,
			api_user_override=resolved_api_user,
			use_proxy=provider_config.use_proxy,
			token=token,
		)
		success, user_info_before, user_info_after = result
		if not success and (waf_blocked(user_info_before) or waf_blocked(user_info_after)):
			# Direct API calls were answered with a WAF HTML page even with the WAF cookies;
			# repeat the whole check-in inside the browser page that already passed the WAF.
			return await asyncio.wait_for(
				run_check_in_with_browser(
					account_name,
					provider_config,
					user_cookies,
					api_user=resolved_api_user or account.api_user,
					token=token,
					page=getattr(all_cookies, 'page', None),
				),
				timeout=300,
			)
		if account.has_github_oauth() and pre_login_info and pre_login_info.get('success'):
			# 奖励由重新登录发放：用登录前的余额作为基准，让通知显示本次 +$25。
			return result[0], pre_login_info, result[2]
		return result
	finally:
		await close_prepared_browser(all_cookies)


def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
	*,
	api_user_override: str | None = None,
	use_proxy: bool = False,
	token: str | None = None,
) -> tuple[bool, dict | None, dict | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	try:
		client_kwargs: dict = {'http2': True, 'timeout': 30.0}
		proxy_url = get_proxy_server(use_proxy=use_proxy)
		if proxy_url:
			client_kwargs['proxy'] = proxy_url
			if is_debug_enabled():
				print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
			else:
				print(f'[INFO] {account_name}: HTTP client proxy enabled')
		elif use_proxy:
			print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')

		with httpx.Client(**client_kwargs) as client:
			client.cookies.update(all_cookies)

			is_new_api = provider_config.sign_in_path == NEW_API_CHECKIN_PATH
			provider_domain = provider_config.domain.rstrip('/') if is_new_api else provider_config.domain
			headers = {
				'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
				'Accept': 'application/json, text/plain, */*',
				'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
				'Accept-Encoding': 'gzip, deflate, br, zstd',
				'Referer': provider_config.domain,
				'Origin': provider_config.domain,
				'Connection': 'keep-alive',
				'Sec-Fetch-Dest': 'empty',
				'Sec-Fetch-Mode': 'cors',
				'Sec-Fetch-Site': 'same-origin',
			}
			if is_new_api:
				headers = {'Accept': 'application/json'}
				if not token and all_cookies.get(NEW_API_REFRESH_COOKIE_NAME):
					refreshed_token, refresh_error = exchange_refresh_cookie(client, provider_domain)
					if refreshed_token:
						token = refreshed_token
					else:
						result = CheckinResult('failed', f'刷新会话令牌失败，未发送签到请求。{refresh_error}')
						print(f'[FAILED] {account_name}: {result.message}')
						return False, None, {'new_api_checkin': result}

			api_user = api_user_override or account.api_user
			if api_user and not (is_new_api and token):
				headers[provider_config.api_user_key] = api_user
			if token:
				headers['Authorization'] = f'Bearer {token}'

			user_info_url = f'{provider_domain}{provider_config.user_info_path}'
			user_info_before = get_user_info(client, headers, user_info_url)
			if user_info_before and user_info_before.get('success'):
				print(user_info_before['display'])
			elif user_info_before:
				print(user_info_before.get('error', 'Unknown error'))

			if is_new_api:
				if user_info_before and user_info_before.get('success'):
					result = execute_new_api_checkin(client, provider_domain + NEW_API_CHECKIN_PATH, headers)
				else:
					reason = user_info_before.get('error') if user_info_before else '无法读取账户资料'
					result = CheckinResult('failed', f'账户资料验证失败，未发送签到请求。{reason}')
				level = 'SUCCESS' if result.success else 'FAILED'
				print(f'[{level}] {account_name}: {result.message}')
				user_info_after = user_info_before
				if result.state in ('awarded', 'confirmed'):
					user_info_after = get_user_info(client, headers, user_info_url)
				return result.success, user_info_before, {**(user_info_after or {}), 'new_api_checkin': result}

			if provider_config.needs_manual_check_in():
				success = execute_check_in(client, account_name, provider_config, headers)
				user_info_after = get_user_info(client, headers, user_info_url)
				return success, user_info_before, user_info_after

			user_info_after = get_user_info(client, headers, user_info_url)
			if user_info_after and user_info_after.get('success'):
				print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
				return True, user_info_before, user_info_after
			error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
			print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
			return False, user_info_before, user_info_after

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}
	notified_accounts: set[str] = set()
	need_notify = False
	balance_changed = False

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			success, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			new_api_checkin = user_info_after.get('new_api_checkin') if user_info_after else None
			if success:
				success_count += 1

			should_notify_this_account = new_api_checkin is not None and new_api_checkin.state in (
				'awarded',
				'confirmed',
			)
			need_notify = need_notify or should_notify_this_account

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					check_in_reward = 0 if new_api_checkin else total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if new_api_checkin:
					account_result += f'\n{new_api_checkin.message}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)
				notified_accounts.add(account_name)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')
			notified_accounts.add(account_name)

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				# Exact-name check, not substring: a short account name (e.g. "mi") is a
				# substring of other names (e.g. "huan666-mi") and must not be skipped.
				if account_name not in notified_accounts:
					notification_content.append(format_check_in_notification(detail))
					notified_accounts.add(account_name)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots() if is_debug_enabled() else []
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	sys.exit(0 if success_count > 0 else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
