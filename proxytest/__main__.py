#!/usr/bin/env python3
"""
Скрипт для управления и тестирования прокси-серверов
"""

import requests
import socket
import sys
import argparse
from typing import Dict, Any
import json
from urllib.parse import urlparse

import configparser
import re
import ast
import os
import threading
from pathlib import Path

__version__ = '0.3.0'

# pingtunnel:
#   https://habr.com/ru/articles/1036100/
#   srv: 
#     echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all
#     pingtunnel -type server -key 6667
#   client:
#     pingtunnel -type client -l :6667 -s india.okerr.com -sock5 1 -key 6667
#
# masterdnsvpn: https://github.com/masterking32/MasterDnsVPN/
#   srv: masterdnsvpn -config /etc/masterdnsvpn/server_config.toml
#   client: masterdnsvpnclient -config /etc/vpn/client_config.toml -resolvers /etc/vpn/client_resolvers.txt
#

proxies = None
# urls (and other keys) from the [_default] section
defaults = {}
DEFAULT_SECTION = "_default"


def list_proxies():
    """Вывести список всех прокси"""
    print("Avalable proxy server:\n")
    for name, config in proxies.items():
        print(f"Name: {name}")
        print(f"  Type: {config['type']}")
        print(f"  address: {config['host']}:{config['port']}")
        if config.get('description'):
            print(f"  Description: {config['description']}")
        if config.get('ipv4_only'):
            print("  Resolve: IPv4 only")
        for url in config['urls']:
            print(f"  Test URL: {url}")
        print()

DEFAULT_URL = "http://ip-api.com/json/"
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 30
# Hard limit for one URL, including DNS resolution (which ignores requests timeouts)
URL_DEADLINE = 45


def check_url(test_url: str, requests_proxies: dict) -> tuple[bool, str, str]:
    """
    Request one URL through the proxy.
    Returns (ok, status, result): status is OK or a short error, result is text to show.
    Does not print anything (it may run in a thread that outlives its deadline).
    """
    try:
        response = requests.get(
            test_url,
            proxies=requests_proxies,
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        )
        if "application/json" in response.headers.get('Content-Type', ''):
            try:
                body = json.dumps(response.json(), indent=2, ensure_ascii=False)
            except ValueError:
                body = response.text
        else:
            body = response.text
        body = body.strip()
        if len(body) > 500:
            body = body[:500] + "..."

        if response.status_code == 200:
            return True, "OK", body
        return False, f"HTTP {response.status_code}", body

    except requests.exceptions.ConnectTimeout as e:
        return False, "CONNECT TIMEOUT", root_cause(e)
    except requests.exceptions.ReadTimeout as e:
        return False, "READ TIMEOUT", root_cause(e)
    except requests.exceptions.SSLError as e:
        return False, "SSL ERROR", root_cause(e)
    except requests.exceptions.ConnectionError as e:
        if is_dns_error(e):
            return False, "DNS ERROR", root_cause(e)
        if isinstance(e, requests.exceptions.ProxyError):
            return False, "PROXY ERROR", root_cause(e)
        return False, "CONNECTION ERROR", root_cause(e)
    except requests.exceptions.RequestException as e:
        return False, "ERROR", root_cause(e)
    except Exception as e:
        return False, "ERROR", f"unexpected: {e!r}"


def exception_chain(exc: BaseException):
    """Yield exc and everything nested in it (cause, context, args, urllib3 reason)"""
    seen = set()
    stack = [exc]
    while stack:
        e = stack.pop()
        # .reason may be a plain string (e.g. ssl.SSLError), skip non-exceptions
        if not isinstance(e, BaseException) or id(e) in seen:
            continue
        seen.add(id(e))
        yield e
        stack.extend([e.__cause__, e.__context__])
        stack.extend(a for a in getattr(e, "args", ()) if isinstance(a, BaseException))
        stack.append(getattr(e, "reason", None))


def root_cause(exc: BaseException) -> str:
    """Short message of the innermost exception, without urllib3 object reprs"""
    nested = [e for e in exception_chain(exc)
              if not any(isinstance(a, BaseException) for a in getattr(e, "args", ()))
              and not isinstance(getattr(e, "reason", None), BaseException)]
    msg = str(nested[-1] if nested else exc)
    msg = re.sub(r"<[^>]*>: ", "", msg)
    return msg or type(exc).__name__


def is_dns_error(exc: BaseException) -> bool:
    """Look for a name resolution failure anywhere in the exception chain"""
    return any(isinstance(e, socket.gaierror) or type(e).__name__ == "NameResolutionError"
               for e in exception_chain(exc))


_orig_getaddrinfo = socket.getaddrinfo


def force_ipv4() -> None:
    """
    Make every name resolution return only IPv4 addresses.
    Matters for socks5 (local DNS): PySocks takes the first address, which is
    usually IPv6, and a proxy exit without IPv6 then drops the connection.
    """
    if socket.getaddrinfo is not _orig_getaddrinfo:
        return

    def getaddrinfo_v4(host, port, family=0, type=0, proto=0, flags=0):
        return _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)
    socket.getaddrinfo = getaddrinfo_v4


def run_interruptible(func, *args, deadline: float):
    """
    Run func in a daemon thread. The main thread only waits on join(), so
    Ctrl-C is handled immediately even if the worker is stuck in getaddrinfo().
    Returns (finished, result).
    """
    result = {}

    def worker():
        try:
            result["value"] = func(*args)
        except Exception as e:
            result["error"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(deadline)
    if t.is_alive():
        return False, None
    if "error" in result:
        raise result["error"]
    return True, result.get("value")


def test_proxy(proxy_name: str, test_urls: list[str] | None = None) -> bool:
    if proxy_name not in proxies:
        print(f"Ошибка: прокси '{proxy_name}' не найден")
        print("Доступные прокси:", ", ".join(proxies.keys()))
        return False
    return run_tests(proxy_name, proxies[proxy_name], test_urls)


def test_port(port: int, test_urls: list[str] | None = None) -> bool:
    """Test a local SOCKS proxy on the given port (DNS is resolved by the proxy)"""
    proxy_config = {
        'type': 'socks5h',
        'host': '127.0.0.1',
        'port': port,
        'urls': defaults.get('urls') or [DEFAULT_URL],
        'ipv4_only': defaults.get('ipv4_only', False),
    }
    return run_tests(f"port {port}", proxy_config, test_urls)


def run_tests(proxy_name: str, proxy_config: dict, test_urls: list[str] | None = None) -> bool:
    if proxy_config.get('ipv4_only'):
        force_ipv4()
    if not test_urls:
        test_urls = proxy_config['urls']

    proxy_url = f"{proxy_config['type']}://{proxy_config['host']}:{proxy_config['port']}"
    requests_proxies = {
        'http': proxy_url,
        'https': proxy_url
    }

    print(f"Testing proxy: {proxy_name}")
    print(f"type: {proxy_config['type']}")
    print(f"address: {proxy_config['host']}:{proxy_config['port']}")
    if socket.getaddrinfo is not _orig_getaddrinfo:
        print("resolve: IPv4 only")
    print()

    results = {}
    for test_url in test_urls:
        try:
            finished, value = run_interruptible(check_url, test_url, requests_proxies, deadline=URL_DEADLINE)
        except Exception as e:
            finished, value = True, (False, "ERROR", f"unexpected: {e!r}")
        if finished:
            ok, status, result = value
        else:
            ok, status, result = False, "TIMEOUT", f"no answer in {URL_DEADLINE}s (stuck in DNS resolution?)"
        print(f"[{status}] {test_url}")
        if result:
            print(result)
        print()
        results[test_url] = ok

    return all(results.values())


def find_config() -> Path | None:
    CONFIG_FILENAME = f"proxytest.conf"

    CONFIG_SEARCH_PATHS = [
        Path(f"/etc/{CONFIG_FILENAME}"),
        Path(f"/etc/proxytest/{CONFIG_FILENAME}"),
        Path(f"/usr/local/etc/{CONFIG_FILENAME}"),
        Path.home() / f".{CONFIG_FILENAME}",
        Path.home() / f".config" / "proxytext" / CONFIG_FILENAME,
        Path(CONFIG_FILENAME),  # текущая директория
    ]

    for path in CONFIG_SEARCH_PATHS:
        if path.exists():
            return path

    searched = "\n  ".join(str(p) for p in CONFIG_SEARCH_PATHS)
    raise FileNotFoundError(
        f"Config file not found. Searched in:\n  {searched}"
    )

def join_multiline_lists(text: str) -> str:
    """
    configparser requires continuation lines to be indented, so a list like
        urls = [
          "https://a",
          "https://b"
        ]
    fails on the unindented "]". Join such lists into one line before parsing.
    """
    out = []
    buf = None
    for line in text.splitlines():
        if buf is not None:
            buf += " " + line.strip()
            if line.strip().endswith("]"):
                out.append(buf)
                buf = None
            continue
        m = re.match(r"^\s*[^#;\s][^=:]*[=:]\s*\[", line)
        if m and not line.rstrip().endswith("]"):
            buf = line.rstrip()
        else:
            out.append(line)
    if buf is not None:
        out.append(buf)
    return "\n".join(out) + "\n"


def parse_bool(value, section: str, key: str) -> bool:
    if isinstance(value, bool):
        return value
    v = str(value).strip().lower()
    if v in configparser.ConfigParser.BOOLEAN_STATES:
        return configparser.ConfigParser.BOOLEAN_STATES[v]
    raise ValueError(f"[{section}] {key} must be yes/no, got {value!r}")


def parse_urls(value: str, section: str) -> list[str]:
    value = value.strip()
    if value.startswith("["):
        try:
            urls = ast.literal_eval(value)
        except (ValueError, SyntaxError) as e:
            raise ValueError(f"[{section}] invalid urls list: {value!r}") from e
        if not isinstance(urls, (list, tuple)) or not all(isinstance(u, str) for u in urls):
            raise ValueError(f"[{section}] urls must be a list of strings")
        return list(urls)
    # plain form: urls = https://a https://b  (whitespace/comma separated)
    return [u for u in re.split(r"[\s,]+", value) if u]


def normalize_urls(cfg: dict, section: str) -> None:
    if "urls" in cfg:
        cfg["urls"] = parse_urls(cfg["urls"], section)
    elif "url" in cfg:
        cfg["urls"] = [cfg.pop("url")]


def load_config(path: Path) -> tuple[dict, dict]:
    """Returns (proxies, defaults). Keys of [_default] apply to every proxy."""
    parser = configparser.ConfigParser()
    parser.read_string(join_multiline_lists(Path(path).read_text(encoding="utf-8")), source=str(path))

    cfg_defaults = {}
    if parser.has_section(DEFAULT_SECTION):
        cfg_defaults = dict(parser[DEFAULT_SECTION])
        normalize_urls(cfg_defaults, DEFAULT_SECTION)
        cfg_defaults["ipv4_only"] = parse_bool(cfg_defaults.get("ipv4_only", "no"), DEFAULT_SECTION, "ipv4_only")

    result = {}
    for section in parser.sections():
        if section == DEFAULT_SECTION:
            continue
        cfg = dict(parser[section])
        normalize_urls(cfg, section)
        cfg = {**cfg_defaults, **cfg}
        for key in ("type", "host", "port"):
            if key not in cfg:
                raise ValueError(f"[{section}] missing key '{key}'")
        try:
            cfg["port"] = int(cfg["port"])
        except ValueError:
            raise ValueError(f"[{section}] port must be a number, got {cfg['port']!r}")
        cfg["ipv4_only"] = parse_bool(cfg.get("ipv4_only", "no"), section, "ipv4_only")
        if not cfg.get("urls"):
            cfg["urls"] = [DEFAULT_URL]
        result[section] = cfg
    return result, cfg_defaults

def load_proxies(config_path: str | None, required: bool = True) -> None:
    global proxies, defaults

    if config_path is None:
        try:
            config_path = find_config()
        except FileNotFoundError:
            if required:
                raise
            proxies, defaults = {}, {}
            return

    print(f"[proxytest] Using config: {config_path}")
    try:
        proxies, defaults = load_config(config_path)
    except (ValueError, KeyError, configparser.Error) as e:
        if isinstance(e, KeyError):
            e = f"missing key {e}"
        print(f"[proxytest] Config error: {e}", file=sys.stderr)
        sys.exit(2)


def existing_file(value: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"File not found: {value}")
    return path

def port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port: {value}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range: {value}")
    return port

def main():
    parser = argparse.ArgumentParser(prog='proxytest', description=f'proxy server check (version {__version__})')
    parser.add_argument('-V', '--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('proxy_name', nargs='?', help='proxy name')
    parser.add_argument('--url', action='append', default=None,
                        help='URL for testing (can be repeated); overrides urls from config')
    parser.add_argument('-p', '--port', type=port_number, default=None,
                        help='test SOCKS proxy (socks5h) on 127.0.0.1:PORT instead of a named proxy')
    parser.add_argument('-4', '--ipv4-only', action='store_true',
                        help='resolve names to IPv4 only (useful for socks5 when proxy exit has no IPv6); same as ipv4_only = yes in config')
    parser.add_argument('-c', '--config', help='Path to config file', default=None, type=existing_file)

    args = parser.parse_args()

    if args.port is not None and args.proxy_name:
        parser.error("use either proxy_name or -p/--port, not both")

    if args.ipv4_only:
        force_ipv4()

    # with -p the config is optional (only [_default] urls are taken from it)
    load_proxies(args.config, required=args.port is None)

    if args.port is not None:
        try:
            success = test_port(args.port, args.url)
        except KeyboardInterrupt:
            print("\nCtrl-C? Okay, bye!")
            sys.exit(130)
        sys.exit(0 if success else 1)
    elif args.proxy_name:
        # Basic test
        try:
            success = test_proxy(args.proxy_name, args.url)
        except KeyboardInterrupt:
            print("\nCtrl-C? Okay, bye!")
            sys.exit(130)
        sys.exit(0 if success else 1)
    else:
        list_proxies()
        print("\nИспользование:")
        print("  proxytest [имя_прокси] [--url URL ...]")
        print("  proxytest proxy1")
        print("  proxytest proxy2 --url https://httpbin.org/ip --url https://ip.me")
        print("  proxytest -p 1080")
        print("  URLs for IP: https://linuxconfig.org/how-to-use-curl-to-get-public-ip-address")

if __name__ == "__main__":
    main()
