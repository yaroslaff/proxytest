# Proxytest

Test HTTP / SOCKS proxies.

### Install
~~~
pipx install git+http://github.com/yaroslaff/proxytest.git
~~~

### Configuration
Example config file (`/etc/proxytest.conf`)
~~~
[_default]
urls = [
  "https://cloudflare.com/cdn-cgi/trace",
  "https://ip.me"
]

[wireproxy-jul]
type = http
host = localhost
port = 31281
description = my main http proxy

[warp]
type = socks5
host = 127.0.0.1
port = 1188
urls = [
  "https://cloudflare.com/cdn-cgi/trace",
  "https://ip.me"
]
~~~

`urls` is optional: a list of URLs to test (all must succeed for exit code 0).
It can also be written in one line (`urls = ["https://a", "https://b"]`) or as
space-separated URLs (`urls = https://a https://b`). `--url` (can be repeated)
overrides `urls`.

`ipv4_only = yes` makes name resolution return only IPv4 addresses (same as `-4`, see
below). Default is `no`.

The `[_default]` section is not a proxy: its keys (e.g. `urls`) are used for every
proxy that does not set them. If `urls` is set neither in the proxy nor in
`[_default]`, `http://ip-api.com/json/` is used.

Each URL has a connect timeout of 5s, read timeout of 30s and a hard limit of 45s
(including DNS resolution). Ctrl-C works immediately, even while DNS is hanging.

### Usage
(I skipped some data in output)

~~~
$ proxytest warp
[proxytest] Using config: /etc/proxytest.conf
Testing proxy: warp
type: socks5
address: 127.0.0.1:1188

[OK] https://cloudflare.com/cdn-cgi/trace
fl=---
h=cloudflare.com
ip=---
...
warp=on
...

[HTTP 403] https://ip.me
Forbidden

~~~

### Quick test of a local SOCKS port
~~~
$ proxytest -p 1080
~~~
Tests `socks5h://127.0.0.1:1080` (DNS is resolved by the proxy) using `urls` from
`[_default]` (or the built-in default). A config file is not required for `-p`.

### IPv6 problems with socks5
With `type = socks5` names are resolved locally and the proxy gets an IP address,
usually IPv6 if the site has one. If the proxy exit has no IPv6, the connection is
dropped and you see `[SSL ERROR] ... UNEXPECTED_EOF_WHILE_READING`. Use
`type = socks5h` (the proxy resolves names), or `-4` / `ipv4_only = yes` to resolve
to IPv4 only.
If a test fails without `-4` and passes with it, the proxy exit lacks IPv6.

### Options
~~~
$ proxytest -h
usage: proxytest [-h] [-V] [--url URL] [-p PORT] [-4] [-c CONFIG] [proxy_name]

proxy server check (version 0.3.0)

positional arguments:
  proxy_name           proxy name

options:
  -h, --help           show this help message and exit
  -V, --version        show program's version number and exit
  --url URL            URL for testing (can be repeated); overrides urls from
                       config
  -p, --port PORT      test SOCKS proxy (socks5h) on 127.0.0.1:PORT instead of
                       a named proxy
  -4, --ipv4-only      resolve names to IPv4 only (useful for socks5 when
                       proxy exit has no IPv6); same as ipv4_only = yes in
                       config
  -c, --config CONFIG  Path to config file
~~~
