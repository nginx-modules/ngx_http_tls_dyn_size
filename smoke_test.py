#!/usr/bin/env python3
"""Check nginx dynamic TLS record sizes using only the Python standard library."""

import argparse
import hashlib
import os
import socket
import ssl
import sys
import time
from collections import Counter
from urllib.parse import urlsplit


class SmokeTestError(Exception):
    pass


class TLSClient:
    def __init__(self, host, port, version, timeout, cafile):
        context = ssl.create_default_context(cafile=cafile)
        context.minimum_version = version
        context.maximum_version = version
        context.set_alpn_protocols(["http/1.1"])

        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing,
                                    server_hostname=host)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.host = host
        self.port = port

        try:
            while True:
                try:
                    self.tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    self.flush()
                    self.receive()
                except ssl.SSLWantWriteError:
                    self.flush()
            self.flush()
        except Exception:
            self.sock.close()
            raise

    def close(self):
        self.sock.close()

    def flush(self):
        while True:
            data = self.outgoing.read()
            if not data:
                return
            self.sock.sendall(data)

    def receive(self):
        data = self.sock.recv(65536)
        if not data:
            raise SmokeTestError("connection closed before the response finished")
        self.incoming.write(data)

    def request(self, path, expected_size, expected_hash):
        host = "[%s]" % self.host if ":" in self.host else self.host
        host_header = host if self.port == 443 else "%s:%d" % (host, self.port)
        request = ("GET %s HTTP/1.1\r\nHost: %s\r\n"
                   "Connection: keep-alive\r\nAccept-Encoding: identity\r\n\r\n"
                   % (path, host_header)).encode("ascii")
        self.tls.write(request)
        self.flush()

        sizes = []
        header_bytes = bytearray()
        remaining = None
        digest = hashlib.sha256()

        while remaining is None or remaining > 0:
            try:
                part = self.tls.read(65536)
            except ssl.SSLWantReadError:
                self.flush()
                self.receive()
                continue
            except ssl.SSLWantWriteError:
                self.flush()
                continue

            if not part:
                raise SmokeTestError("TLS connection closed before the response finished")

            sizes.append(len(part))

            if remaining is None:
                header_bytes.extend(part)
                marker = header_bytes.find(b"\r\n\r\n")
                if marker < 0:
                    if len(header_bytes) > 65536:
                        raise SmokeTestError("response headers exceed 64 KiB")
                    continue

                header = bytes(header_bytes[:marker])
                body = bytes(header_bytes[marker + 4:])
                lines = header.split(b"\r\n")
                if not lines[0].startswith(b"HTTP/1.1 200 "):
                    raise SmokeTestError("expected HTTP 200, got %s" %
                                         lines[0].decode("ascii", "replace"))

                headers = {}
                for line in lines[1:]:
                    if b":" in line:
                        name, value = line.split(b":", 1)
                        headers[name.strip().lower()] = value.strip()

                if (b"content-encoding" in headers
                        and headers[b"content-encoding"] != b"identity"):
                    raise SmokeTestError("server compressed the test file; "
                                         "serve it without compression")
                if b"transfer-encoding" in headers:
                    raise SmokeTestError("test file must have Content-Length, not chunked encoding")
                if headers.get(b"connection", b"").lower() == b"close":
                    raise SmokeTestError("server closed keep-alive; idle reset cannot be tested")
                try:
                    remaining = int(headers[b"content-length"])
                except (KeyError, ValueError):
                    raise SmokeTestError("response has no valid Content-Length")
                if remaining != expected_size:
                    raise SmokeTestError("Content-Length is %d; local file is %d bytes" %
                                         (remaining, expected_size))
                header_bytes.clear()
            else:
                body = part

            if len(body) > remaining:
                raise SmokeTestError("response contains more data than Content-Length")
            digest.update(body)
            remaining -= len(body)

        if digest.digest() != expected_hash:
            raise SmokeTestError("downloaded file does not match the local file (SHA-256)")
        return sizes


def prepare(args):
    if args.size_mib < 1:
        raise SmokeTestError("--size-mib must be at least 1")
    total = args.size_mib * 1024 * 1024
    with open(args.file, "xb") as output:
        remaining = total
        while remaining:
            chunk = os.urandom(min(remaining, 65536))
            output.write(chunk)
            remaining -= len(chunk)
    print("Created %s (%d bytes). Copy this same file to the nginx document root."
          % (args.file, total))


def check(args):
    url = urlsplit(args.url)
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise SmokeTestError("URL must be an https:// URL without credentials")
    if url.fragment:
        raise SmokeTestError("URL must not contain a fragment")
    path = url.path or "/"
    if url.query:
        path += "?" + url.query
    if any(char in path for char in "\r\n"):
        raise SmokeTestError("URL path contains a newline")
    try:
        path.encode("ascii")
        port = url.port or 443
    except (UnicodeEncodeError, ValueError):
        raise SmokeTestError("URL path must be ASCII and port must be valid")

    if not (0 < args.size_lo < args.size_hi < args.buffer_size <= 16384):
        raise SmokeTestError("expected sizes must satisfy 0 < lo < hi < buffer <= 16384")
    if args.idle_seconds <= 0:
        raise SmokeTestError("--idle-seconds must be positive")
    if args.socket_timeout <= 0:
        raise SmokeTestError("--socket-timeout must be positive")

    expected_hash = hashlib.sha256()
    expected_size = 0
    with open(args.file, "rb") as source:
        while True:
            chunk = source.read(65536)
            if not chunk:
                break
            expected_hash.update(chunk)
            expected_size += len(chunk)
    if expected_size < 1024 * 1024:
        raise SmokeTestError("use a test file of at least 1 MiB")
    digest = expected_hash.digest()

    versions = {"1.2": ssl.TLSVersion.TLSv1_2,
                "1.3": ssl.TLSVersion.TLSv1_3}
    selected = list(versions) if args.tls == "both" else [args.tls]

    for label in selected:
        client = TLSClient(url.hostname, port, versions[label],
                           args.socket_timeout, args.cafile)
        try:
            first = client.request(path, expected_size, digest)
            positions = []
            for size in (args.size_lo, args.size_hi, args.buffer_size):
                try:
                    positions.append(first.index(size))
                except ValueError:
                    raise SmokeTestError("TLS %s: no %d-byte record; observed sizes: %s. "
                                         "Check record settings and disable sendfile "
                                         "for this test URL."
                                         % (label, size, sorted(set(first))))
            if positions != sorted(positions) or len(set(positions)) != 3:
                raise SmokeTestError("TLS %s: record sizes appeared out of order" % label)

            time.sleep(args.idle_seconds)
            second = client.request(path, expected_size, digest)
            if second[0] > args.size_lo or args.size_lo not in second[:5]:
                raise SmokeTestError("TLS %s: records did not reset after %.2f seconds idle; "
                                     "first record sizes: %s" %
                                     (label, args.idle_seconds, second[:5]))

            counts = Counter(first)
            print("TLS %s: PASS; %d bytes match; record sizes %d (%d), %d (%d), "
                  "%d (%d); idle reset PASS" %
                  (label, expected_size, args.size_lo, counts[args.size_lo],
                   args.size_hi, counts[args.size_hi], args.buffer_size,
                   counts[args.buffer_size]))
        finally:
            client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("prepare", help="create a random test file")
    create.add_argument("file", help="output file; must not already exist")
    create.add_argument("--size-mib", type=int, default=1)
    create.set_defaults(func=prepare)

    verify = subparsers.add_parser("check", help="check an HTTPS server")
    verify.add_argument("url", help="URL serving the test file")
    verify.add_argument("file", help="matching local test file")
    verify.add_argument("--tls", choices=("1.2", "1.3", "both"), default="both")
    verify.add_argument("--size-lo", type=int, default=1369)
    verify.add_argument("--size-hi", type=int, default=4229)
    verify.add_argument("--buffer-size", type=int, default=16384)
    verify.add_argument("--idle-seconds", type=float, default=1.25)
    verify.add_argument("--socket-timeout", type=float, default=15)
    verify.add_argument("--cafile", help="CA file for a local or private certificate")
    verify.set_defaults(func=check)

    args = parser.parse_args()
    try:
        args.func(args)
    except (SmokeTestError, OSError, ssl.SSLError, ValueError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
