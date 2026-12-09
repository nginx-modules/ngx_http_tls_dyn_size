# Optimizing TLS over TCP to reduce latency for NGINX

* [`nginx__dynamic_tls_records`](https://github.com/cloudflare/sslconfig/blob/3e45b99/patches/)
* [`Optimizing HTTP/2 prioritization with BBR and tcp_notsent_lowat`](https://blog.cloudflare.com/http-2-prioritization-with-nginx/)

### What we do now

We use a static record size of 4K.
This gives a good balance of latency and throughput.

#### Configuration

*Example*

```nginx
http {
  ssl_dyn_rec_enable on;
}
```

#### Smoke test

The [smoke test](smoke_test.py) uses Python 3 and its standard library. Run it
from a client machine that can reach the HTTPS server. It checks TLS 1.2 and
TLS 1.3, downloads a file over HTTP/1.1, compares its SHA-256 hash with a local
copy, observes all three plaintext TLS record sizes, and checks that small
records return after an idle period. It measures plaintext record lengths using
`SSL_read`, which [returns at most one TLS record per call](https://docs.openssl.org/3.5/man3/SSL_read/).

1. Create a 1 MiB file on the client machine. Keep this copy for the test:

   ```sh
   python3 smoke_test.py prepare random.txt
   ```

2. Copy that **same file** to the nginx document root. For example:

   ```sh
   scp random.txt user@example.com:/tmp/random.txt
   # On the server:
   sudo install -m 0644 /tmp/random.txt /var/www/example.com/random.txt
   ```

3. Enable the patch on the HTTPS server and use a 16 KiB TLS buffer. Add an
   exact location for the test file. `sendfile off` matters here: on some
   builds, the TLS sendfile path bypasses the record sizes set by this patch.

   ```nginx
   ssl_dyn_rec_enable on;
   ssl_buffer_size 16k;

   location = /random.txt {
       sendfile off;
       limit_except GET { deny all; }
       try_files $uri =404;
   }
   ```

   Check and reload nginx with the commands appropriate for your installation,
   such as `nginx -t && nginx -s reload`.

4. Run the check from the client machine:

   ```sh
   python3 smoke_test.py check https://example.com/random.txt random.txt
   ```

   With the patch defaults, a passing run reports 1,369-byte records, then
   4,229-byte records, then 16,384-byte records, followed by a successful idle
   reset. The idle pause defaults to 1.25 seconds, which exceeds the default
   `ssl_dyn_rec_timeout` of 1 second. Use `--idle-seconds` if your timeout is
   longer, or `--size-lo`, `--size-hi`, and `--buffer-size` if you changed those
   settings. Use `--tls 1.2` or `--tls 1.3` to check only one protocol. TLS
   certificates are verified; use `--cafile` to trust a private test CA.

The test needs a direct 200 response with `Content-Length` and no compression
or redirect. If it reports only 4 KiB records after the initial stage, check
that `sendfile off` applies to the test location. Remove the test location and
file when finished.

#### Optimize latency

By initialy sending small (1 TCP segment) sized records,
we are able to avoid HoL blocking of the first byte.
This means TTFB is sometime lower by a whole RTT.

#### Optimizing throughput

By sending increasingly larger records later in the connection,
when HoL is not a problem, we reduce the overhead of TLS record
(29 bytes per record with GCM/CHACHA-POLY).

#### Logic

Start each connection with small records
(1369 byte default, change with `ssl_dyn_rec_size_lo`).

After a given number of records (40, change with `ssl_dyn_rec_threshold`)
start sending larger records (4229, `ssl_dyn_rec_size_hi`).

Eventually after the same number of records,
start sending the largest records (`ssl_buffer_size`).

In case the connection idles for a given amount of time
(1s, `ssl_dyn_rec_timeout`), the process repeats itself
(i.e. begin sending small records again).

### Configuration directives

#### ssl_dyn_rec_enable
* **syntax**: `ssl_dyn_rec_enable bool`
* **default**: `off`
* **context**: `http`, `server`

#### ssl_dyn_rec_timeout
* **syntax**: `ssl_dyn_rec_timeout number`
* **default**: `1000`
* **context**: `http`, `server`

We want the initial records to fit into one TCP segment
so we don't get TCP HoL blocking due to TCP Slow Start.

A connection always starts with small records, but after
a given amount of records sent, we make the records larger
to reduce header overhead.

After a connection has idled for a given timeout, begin
the process from the start. The actual parameters are
configurable. If `ssl_dyn_rec_timeout` is `0`, we assume `ssl_dyn_rec` is `off`.

#### ssl_dyn_rec_size_lo
* **syntax**: `ssl_dyn_rec_size_lo number`
* **default**: `1369`
* **context**: `http`, `server`

Default sizes for the dynamic record sizes are defined to fit maximal
TLS + IPv6 overhead in a single TCP segment for lo and 3 segments for hi:
1369 = 1500 - 40 (IP) - 20 (TCP) - 10 (Time) - 61 (Max TLS overhead)

#### ssl_dyn_rec_size_hi
* **syntax**: `ssl_dyn_rec_size_hi number`
* **default**: `4229`
* **context**: `http`, `server`

4229 = (1500 - 40 - 20 - 10) * 3  - 61

#### ssl_dyn_rec_threshold
* **syntax**: `ssl_dyn_rec_threshold number`
* **default**: `40`
* **context**: `http`, `server`

### License

* [Cloudflare](https://github.com/cloudflare), [Vlad Krasnov](https://github.com/vkrasnov)
