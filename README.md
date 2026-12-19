# Proxytest

Test HTTP / SOCKS proxies.

### Install
~~~
pipx install git+http://github.com/yaroslaff/proxytest.git
~~~

### Configuration
Example config file (`/etc/proxytest.conf`)
~~~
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
space-separated URLs (`urls = https://a https://b`). Without `urls`,
`http://ip-api.com/json/` is used. `--url` (can be repeated) overrides `urls`.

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
test url: http://ip-api.com/json/
--------------------------------------------------
✅ OK: proxy works!
status: 200
response (json):
{
  "status": "success",
  "country": "---",
  "countryCode": "---",
  "region": "---",
  "regionName": "---",
  "city": "---",
  "zip": "---",
  "lat": ---,
  "lon": ---,
  "timezone": "---",
  "isp": "Cloudflare, Inc.",
  "org": "Cloudflare WARP",
  "as": "--- Cloudflare, Inc.",
  "query": "---"
}
~~~

### Options
~~~
$ proxytest -h
usage: proxytest [-h] [-V] [--url URL] [-c CONFIG] [proxy_name]

proxy server check (version 0.2.0)

positional arguments:
  proxy_name           proxy name

options:
  -h, --help           show this help message and exit
  -V, --version        show program's version number and exit
  --url URL            URL for testing (can be repeated); overrides urls from
                       config
  -c, --config CONFIG  Path to config file
~~~
