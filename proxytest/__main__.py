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

__version__ = '0.2.0'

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


def list_proxies():
    """Вывести список всех прокси"""
    print("Avalable proxy server:\n")
    for name, config in proxies.items():
        print(f"Name: {name}")
        print(f"  Type: {config['type']}")
        print(f"  address: {config['host']}:{config['port']}")
        if config.get('description'):
            print(f"  Description: {config['description']}")
        for url in config['urls']:
            print(f"  Test URL: {url}")
        print()

DEFAULT_URL = "http://ip-api.com/json/"
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 30
# Hard limit for one URL, including DNS resolution (which ignores requests timeouts)
URL_DEADLINE = 45


def check_url(test_url: str, requests_proxies: dict) -> bool:
    """Request one URL through the proxy and print the result"""
    try:
        response = requests.get(
            test_url,
            proxies=requests_proxies,
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        )

        if response.status_code == 200:
            print("✅ OK: proxy works!")
            print(f"status: {response.status_code}")
            if "application/json" in response.headers.get('Content-Type', ''):
                print("response (json):")
                print(json.dumps(response.json(), indent=2))
            else:
                print("response (text):")
                text = response.text
                print(text[:500] + ("..." if len(text) > 500 else ""))
            return True
        else:
            print(f"❌ ERROR: invalid code: {response.status_code}")
            print(f"server response: {response.text[:200]}...")
            return False

    except requests.exceptions.ConnectTimeout:
        print("❌ ERROR: Connect timeout")
        return False
    except requests.exceptions.ReadTimeout:
        print("❌ ERROR: Read timeout")
        return False
    except requests.exceptions.ConnectionError as e:
        if is_dns_error(e):
            print(f"❌ ERROR: DNS resolution failed: {e}")
        else:
            print(f"❌ ERROR: Connection error: {e}")
        return False
    except requests.exceptions.RequestException as e:
        print(f"❌ ERROR: {e}")
        return False
    except Exception as e:
        print(f"❌ ERROR (unexpected): {e}")
        return False


def is_dns_error(exc: BaseException) -> bool:
    """Walk the exception chain looking for a name resolution failure"""
    seen = set()
    stack = [exc]
    while stack:
        e = stack.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, socket.gaierror) or type(e).__name__ == "NameResolutionError":
            return True
        stack.extend([e.__cause__, e.__context__])
        stack.extend(a for a in getattr(e, "args", ()) if isinstance(a, BaseException))
        stack.append(getattr(e, "reason", None))
    return False


def run_interruptible(func, *args, deadline: float):
    """
    Run func in a daemon thread. The main thread only waits on join(), so
    Ctrl-C is handled immediately even if the worker is stuck in getaddrinfo().
    Returns (finished, result).
    """
    result = {}
    t = threading.Thread(target=lambda: result.update(value=func(*args)), daemon=True)
    t.start()
    t.join(deadline)
    if t.is_alive():
        return False, None
    return True, result.get("value")


def test_proxy(proxy_name: str, test_urls: list[str] | None = None) -> bool:
    if proxy_name not in proxies:
        print(f"Ошибка: прокси '{proxy_name}' не найден")
        print("Доступные прокси:", ", ".join(proxies.keys()))
        return False

    proxy_config = proxies[proxy_name]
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

    results = {}
    for test_url in test_urls:
        print("-" * 50)
        print(f"test url: {test_url}")
        finished, ok = run_interruptible(check_url, test_url, requests_proxies, deadline=URL_DEADLINE)
        if not finished:
            print(f"❌ ERROR: no answer in {URL_DEADLINE}s (stuck in DNS resolution?)")
            ok = False
        results[test_url] = bool(ok)

    if len(results) > 1:
        print("=" * 50)
        for url, ok in results.items():
            print(f"{'✅' if ok else '❌'} {url}")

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


def load_config(path: Path) -> dict:
    parser = configparser.ConfigParser()
    parser.read_string(join_multiline_lists(Path(path).read_text(encoding="utf-8")), source=str(path))
    result = {section: dict(parser[section]) for section in parser.sections()}
    for section, cfg in result.items():
        cfg["port"] = int(cfg["port"])
        if "urls" in cfg:
            cfg["urls"] = parse_urls(cfg["urls"], section)
        elif "url" in cfg:
            cfg["urls"] = [cfg.pop("url")]
        if not cfg.get("urls"):
            cfg["urls"] = [DEFAULT_URL]
    return result

def load_proxies(config_path: str | None) -> dict:
    global proxies
    
    if config_path is None:
        config_path = find_config()

    print(f"[proxytest] Using config: {config_path}")
    proxies = load_config(config_path)


def existing_file(value: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"File not found: {value}")
    return path

def main():
    parser = argparse.ArgumentParser(prog='proxytest', description=f'proxy server check (version {__version__})')
    parser.add_argument('-V', '--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('proxy_name', nargs='?', help='proxy name')
    parser.add_argument('--url', action='append', default=None,
                        help='URL for testing (can be repeated); overrides urls from config')
    parser.add_argument('-c', '--config', help='Path to config file', default=None, type=existing_file)
    
    args = parser.parse_args()

    load_proxies(args.config)

    if args.proxy_name:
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
        print("  URLs for IP: https://linuxconfig.org/how-to-use-curl-to-get-public-ip-address")

if __name__ == "__main__":
    main()
