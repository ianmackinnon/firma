# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""
Pytest plugin to be imported by `conftest.py`.
"""

# pylint: disable=redefined-outer-name

import os
import re
import json
import copy
import time
import shlex
import logging
import datetime
import traceback
import urllib.parse
from typing import Iterable
from pathlib import Path
from subprocess import Popen, PIPE

import requests
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry
from onetimepass import get_totp

import pytest
import jsonschema

from firma.util.env import load_env_app
from firma.browser import SeleniumDriver



LOG = logging.getLogger("pytest_firma")



DURATION = {}
VC_ID = None
DURATION_LOG = None
DEFAULT_STATUS_TIMEOUT = 1


# Exceptions



class HttpConnectionError(Exception):
    def __init__(self, message, url, *args, **kwargs):
        super().__init__(message, *args, **kwargs)
        LOG.error(url)
        LOG.error(message)
        pytest.exit(message)



def get_vc_id():
    cmd = """\
echo $(git rev-parse --short HEAD)\
$(if ! git diff-files --quiet; then echo -dirty; fi)\
"""
    process = Popen(cmd, shell=True, stdout=PIPE, stderr=PIPE)
    (out, err) = process.communicate()
    out = out.decode("utf-8")
    err = err.decode("utf-8")

    if out:
        match = re.compile(r"^([0-f]{7,32}(:?-dirty)?)").match(out)
        if match:
            return match.group(0)
        LOG.warning(out)

    if err:
        LOG.error(err)

    return None



def get_duration_log(log_dir):
    if not VC_ID:
        return None

    timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d.%H-%M-%S.utc")

    log_path = Path(log_dir)
    file_path = log_path / f"test.{timestamp}.{VC_ID}.log"

    log_path.mkdir(exist_ok=True)
    LOG.info("Opening duration log %s", file_path.resolve())

    return open(file_path, "w", encoding="utf-8")



# Pytest functions



def pytest_addoption(parser):
    parser.addoption("--base-url")
    parser.addoption("--driver")
    parser.addoption("--driver-path")
    parser.addoption("--driver-timeout", type=float, default=5)
    parser.addoption("--chrome-options-extra", action="append", default=None)
    parser.addoption("--mode")
    parser.addoption("--profile", action="store_true")
    parser.addoption("--server-retry", action="store_true", default=None)
    parser.addoption("--hide-header", action="store_true")
    parser.addoption("--devtools", action="store_true")
    parser.addoption("--show-browser", action="store_true")
    parser.addoption("--keep-browser", type=int, default=None)
    parser.addoption("--keep-browser-always", type=int, default=None)
    parser.addoption("--geometry", default="1600x1200+2100+120")
    parser.addoption("--socks5-proxy")
    parser.addoption("--ssl-cert", action="append")
    parser.addoption("--credentials")
    parser.addoption("--log-dir")



def pytest_configure(config):
    if config.option.mode:
        # Dotenv files will only be sought in the current working directory.
        load_env_app(Path("."), mode=config.option.mode)

    if config.option.base_url is None:
        config.option.base_url = os.environ.get("BASE_URL", None)

    if config.option.credentials is None:
        config.option.credentials = os.environ.get("CREDENTIALS", None)

    if config.option.server_retry is None:
        config.option.server_retry = os.environ.get("TEST_SERVER_RETRY", None)
        if config.option.server_retry is not None:
            config.option.server_retry = bool(int(config.option.server_retry))

    ssl_cert_list = config.getoption("--ssl-cert")
    if ssl_cert_list:
        ssl_cert_lookup = []
        for item in ssl_cert_list:
            (pattern, cert_path) = item.split(" = ")
            regex = re.compile(pattern)
            cert_path = Path(cert_path)

            assert cert_path.exists()

            ssl_cert_lookup.append({
                "regex": regex,
                "path": cert_path,
            })

        config.option.ssl_cert_lookup = ssl_cert_lookup



def pytest_sessionstart(session):
    global VC_ID, DURATION_LOG

    VC_ID = get_vc_id()
    if session.config.option.log_dir:
        DURATION_LOG = get_duration_log(session.config.option.log_dir)

    if session.config.option.hide_header:
        session.verbose = session.config.option.verbose
        session.config.option.verbose = -1



def pytest_runtestloop(session):
    if session.config.option.hide_header:
        verbose = session.verbose
        session.config.option.verbose = verbose
        del session.verbose



@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(
        item, call
):  # pylint: disable=unused-argument
    """
    If `test_server_status` failed, abandon all other tests.
    """

    outcome = yield
    report = outcome.get_result()

    if item.name == "test_server_status" and report.outcome != "passed":
        LOG.error(report.longrepr)
        raise pytest.UsageError("Server status failed. Aborting tests.")

    setattr(item, "report_" + report.when, report)
    return report



def pytest_runtest_logstart(
        nodeid, location
):  # pylint: disable=unused-argument
    global DURATION
    DURATION[nodeid] = time.time()





def pytest_report_teststatus(report, config):
    write_to_log = DURATION_LOG and not config.option.keep_browser
    if config.option.profile or write_to_log:
        if report.when == "teardown" and report.outcome == "passed":
            duration = time.time() - DURATION[report.nodeid]
            cache = "" #"not-cached" if config.option.no_cache else "maybe-cached"

            if config.option.profile:
                LOG.info("Duration (%s) %0.3f", cache, duration)
            if write_to_log:
                DURATION_LOG.write(f"{report.nodeid} {cache} {duration:0.3f}\n")
                DURATION_LOG.flush()



def pytest_collection_modifyitems(
        session, config, items  # pylint: disable=unused-argument
):

    # Run server status test before other HTTP tests
    #
    # Run unit tests before other HTTP tsts
    #
    # Run fast API tests before slow Selenium tests

    items.sort(key=(lambda item: (
        "server_status" not in item.name,
        "unit" not in item.module.__name__,
        "selenium" in item.fixturenames
    )))



@pytest.fixture(scope="session")
def base_url(request):
    base_url = request.config.option.base_url
    if request.config.option.base_url.endswith("/"):
        pytest.fail("Option `base_url` may not end in a slash")
    return request.config.option.base_url



@pytest.fixture(scope="session")
def sensitive_url(
        request, base_url  # pylint: disable=unused-argument
):
    return False



@pytest.fixture(scope="session")
def credentials(request):
    credentials_path = request.config.option.credentials
    if not credentials_path:
        return None
    data = json.loads(Path(credentials_path).read_text())
    return data



# Requests fixtures



def request_kwargs_ssl_proxy(url, pytest_request=None, **kwargs):
    if kwargs is None:
        kwargs = {}
    else:
        kwargs = copy.deepcopy(kwargs)

    kwargs["allow_redirects"] = False

    if pytest_request and hasattr(pytest_request.config.option, "ssl_cert_lookup"):
        for item in pytest_request.config.option.ssl_cert_lookup:
            if item["regex"].search(url):
                kwargs["verify"] = str(item["path"])
                break
        else:
            kwargs.pop("verify", None)
    else:
        kwargs.pop("verify", None)


    if pytest_request and hasattr(pytest_request.config.option, "socks5_proxy"):
        proxy = pytest_request.config.option.socks5_proxy

        if proxy:
            kwargs["proxies"] = {
                "http": f"socks5://{proxy}",
                "https": f"socks5://{proxy}"
            }
        else:
            kwargs.pop("proxies", None)
    else:
        kwargs.pop("proxies", None)


    return kwargs



def _http_request(
        url,
        retry=False, timeout=None, profile=False,
        pytest_request=None, redirect=True,
        **kwargs
):
    session = requests.Session()

    if retry:
        retries = Retry(
            total=10,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retries)

        session.mount('http://', adapter)
        session.mount('https://', adapter)

    if timeout is not None:
        kwargs["timeout"] = timeout

    if timeout is not None:
        kwargs["timeout"] = timeout

    history = []

    while True:
        # `requests` only allows a single certificate to be supplied.
        # For requests to the dev server we need to use a custom certificate
        # for the initial request, but default certificates for the
        # redirect location, so we must handle redirection ourselves.

        k2 = request_kwargs_ssl_proxy(
            url, pytest_request=pytest_request, **kwargs)
        try:
            response = session.get(url, **k2)
        except (
                requests.exceptions.ConnectionError,
                requests.exceptions.RetryError,
                requests.exceptions.SSLError,
        ) as e:
            raise HttpConnectionError(
                f"Host unreachable ({str(e)})", url=url) from None

        if 502 <= response.status_code <= 503:
            raise HttpConnectionError(
                "%s %s" % (response.status_code, response.reason),
                url=url) from None

        if (300 <= response.status_code <= 399) and redirect:
            location = response.headers.get("Location")
            if not location.startswith("http"):
                location = urllib.parse.urljoin(url, location)
            url = location
            LOG.debug(f"Redirecting to {url}")
            history.append(response)
            continue

        break

    response.history = history

    return response



@pytest.fixture(scope="session")
def http_request():
    yield _http_request



@pytest.fixture(scope="session")
def get_json_params_hook(
        request  # pylint: disable=unused-argument
):
    """
    Overload this to transform parameters before passing to Requests.
    """
    def transform(params):
        return params

    return transform



@pytest.fixture(scope="session")
def get_json(request, http_request, get_json_params_hook):
    """
    Used to get a successful JSON response from an application resource

    `request` here is the pytest `request` fixture.
    """

    def f(
            url,
            retry=False, timeout=None, assert_status_code=None, ignore_result=None,
            **kwargs
    ):
        kwargs["params"] = get_json_params_hook(kwargs.get("params", None))

        if request.config.option.profile:
            LOG.info(url)

        try:
            response = http_request(
                url,
                retry=retry, timeout=timeout,
                profile=request.config.option.profile,
                pytest_request=request,
                **kwargs
            )
        except HttpConnectionError as e:
            pytest.fail(e)

        if response.status_code >= 500:
            pytest.fail(
                "%s %s" % (response.status_code, response.reason)
            )

        if assert_status_code is not None:
            assert response.status_code == assert_status_code

        if ignore_result:
            return None

        try:
            data = response.json()
        except json.decoder.JSONDecodeError:
            LOG.error("%s: response not JSON", url)
            raise

        return data

    yield f



# Selenium fixtures


@pytest.fixture(scope="session")
def selenium_url_hook(
        request  # pylint: disable=unused-argument
):
    "Overload this to transform URLs before passing to Selenium"

    def transform(url):
        return url

    return transform



@pytest.fixture
def selenium_function(request, selenium_url_hook):
    driver = SeleniumDriver(
        driver=None,
        **get_chrome_options(request)
    )

    LOG.debug("Default timeout: %.3f", driver._default_timeout)
    LOG.debug("Retry: %s", request.config.getoption("--server-retry"))

    get_orig = driver.get

    def get(url, *args, **kwargs):
        return get_orig(selenium_url_hook(url), *args, **kwargs)

    driver.get = get

    yield driver

    keep = False
    outcome = request.node.report_call.outcome

    if outcome not in ["passed", "skipped"]:
        screenshot_path = Path("/tmp") / f"{request.node.name}.png"
        driver.save_screenshot(str(screenshot_path))
        LOG.warning("Saved screenshot at failure: `%s`", screenshot_path)
        if request.config.getoption("--keep-browser"):
            keep = request.config.getoption("--keep-browser")
    if request.config.getoption("--keep-browser-always"):
        keep = request.config.getoption("--keep-browser-always")

    if keep:
        driver.keep(keep)

    driver.destroy()



def get_chrome_options(request):
    if "default_timeout" in request.config.option:
        raise Exception("Config option `default_timeout` is deprecated. Use `driver_timeout` instead.")


    options = {
        "socks5_proxy": request.config.option.socks5_proxy,
        "default_timeout": request.config.option.driver_timeout,
        "chromedriver_path": request.config.option.driver_path,
        "geometry": request.config.option.geometry,
        "chrome_options_extra": [],
    }

    if (
            request.config.option.show_browser or
            request.config.option.keep_browser or
            request.config.option.keep_browser_always
    ):
        options["show"] = True

    if request.config.option.devtools:
        options["devtools"] = True

    if request.config.option.chrome_options_extra:
        options["chrome_options_extra"] += request.config.option.chrome_options_extra

    if env_opt_str := os.environ.get("CHROME_OPTIONS_EXTRA", None):
        options["chrome_options_extra"] += shlex.split(env_opt_str, posix=True)

    return options



def generate_selenium_session_fixture(**kwargs):
    """
    kwargs:

    `on_create_hook`:
      A callback with signature  `f(request, selenium)` to run when
      the fixture is created.
    """

    @pytest.fixture(scope="session")
    def fix(request, selenium_url_hook, credentials):
        fail = None


        def on_create_callback(driver):
            nonlocal fail

            get_orig = driver._driver.get

            def get(url, *args, **kwargs):
                return get_orig(selenium_url_hook(url), *args, **kwargs)

            driver.get = get

            if "on_create_hook" in kwargs:
                try:
                    kwargs["on_create_hook"](request, driver, credentials)
                except Exception as e:
                    LOG.error("".join(traceback.format_exception(e)))
                    fail = True


        def on_destroy_callback(driver):
            keep = False

            if request.config.getoption("--keep-browser-always"):
                keep = request.config.getoption("--keep-browser-always")

            if keep:
                driver.keep(keep)


        driver = SeleniumDriver(
            on_create_callback=on_create_callback,
            on_destroy_callback=on_destroy_callback,
            **get_chrome_options(request)
        )

        LOG.debug("Default timeout: %.3f", driver._default_timeout)
        LOG.debug("Retry: %s", request.config.getoption("--server-retry"))

        if not fail:
            yield driver

        driver.destroy()


    return fix



def auth_params(credentials, user_id_key):
    return {
        user_id_key: credentials[user_id_key],
        "password": credentials["password"],
        "token": get_totp(credentials["onetime_secret"]),
    }



selenium_session = generate_selenium_session_fixture()



@pytest.fixture
def selenium(request, selenium_session):
    driver = selenium_session
    yield driver

    outcome = request.node.report_call.outcome

    if outcome not in ["passed", "skipped"]:
        screenshot_path = Path("/tmp") / f"{request.node.name}.png"
        driver.save_screenshot(str(screenshot_path))
        LOG.warning("Saved screenshot at failure: `%s`", screenshot_path)

    history_length = driver.execute_script("return window.history.length;")
    if history_length > 40:
        driver.restart()



def selenium_test_wrap_f(
        selenium,
        ignore_errors: Iterable,
):
    yield


    def is_ignored(item):
        for needle in ignore_errors:
            if isinstance(needle, re.Pattern):
                if bool(needle.search(item["message"])):
                    return True
            else:
                if needle in item["message"]:
                    return True

        return False


    selenium.js_log_flush_to_buffer()

    # Note some JS errors triggered by previous tests' requests
    # (eg. favicon.ico 404). may arrive during the current test.
    # Pre-flushing buffer before running the current test does not solve this.

    fail = None
    if selenium.js_log_buffer_length():
        for item in selenium.js_log_iterate_buffer():
            if is_ignored(item):
                continue

            log_f = {
                "INFO": LOG.info,
                "WARNING": LOG.warning,
                "SEVERE": LOG.error,
            }.get(item["level"], LOG.info)

            if log_f:
                log_f(item["message"])

            if item["level"] in ("SEVERE",):
                fail = True
    selenium.js_log_empty_buffer()

    if fail:
        pytest.fail("Javascript errors")



def parametrize_dict(value_name, param_dict, **pd_kwargs):
    assert " " not in value_name

    key_attr = pd_kwargs.pop("key_attr", None)

    values = []
    for key, value in param_dict.items():
        pytest_marks = []
        value = copy.deepcopy(value)
        if isinstance(value, dict):
            pytest_marks = value.pop("pytest_marks", [])
            if key_attr:
                value[key_attr] = key

        values.append(pytest.param(value, id=key, marks=pytest_marks))

    return pytest.mark.parametrize(value_name, values, **pd_kwargs)



pytest.mark.parametrize_dict = parametrize_dict



def factory_test_server_status(request, base_url, get_json):
    def f(timeout=None):
        server_retry = request.config.getoption("--server-retry")

        if timeout is None:
            timeout = DEFAULT_STATUS_TIMEOUT

        url = f"{base_url}/server-status"
        data = get_json(url, retry=server_retry, timeout=timeout)

        jsonschema.validate(data, {
            "type": "object",
            "required": [
                "label",
                "response",
                "duration",
            ],
        })

    return f



def test_server_status(request, base_url, get_json):
    factory_test_server_status(request, base_url, get_json)()
