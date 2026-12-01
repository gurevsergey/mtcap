"""Run with python3 tests/api_tls.py /path/to/mtcap. Uses only loopback and temporary credentials."""
import concurrent.futures
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class ApiTls(unittest.TestCase):
    def exercise(self, san, trust, expect_login):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            root = Path(tmp)
            cert, key = root / "router.pem", root / "router.key"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=test-fixture", "-addext", "subjectAltName=" + san,
                 "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True,
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(8)
            folder = root / ".config" / "mtcap"
            folder.mkdir(parents=True)
            profile = ('[[device]]\nname="test"\nhost="127.0.0.1"\nuser="fixture"\n'
                       f'port={listener.getsockname()[1]}\n')
            if trust:
                profile += f'ca_file="{cert}"\n'
            (folder / "config.toml").write_text(profile)
            password = secrets.token_urlsafe(16)

            def router():
                with listener.accept()[0] as raw:
                    raw.settimeout(8)
                    try:
                        with ctx.wrap_socket(raw, server_side=True) as tls:
                            with tls.makefile("rb") as stream:
                                first = True
                                while True:
                                    words = []
                                    while True:
                                        prefix = stream.read(1)
                                        if not prefix:
                                            return not first
                                        if prefix == b"\0":
                                            break
                                        size = prefix[0]
                                        self.assertLess(size, 128)
                                        words.append(stream.read(size))
                                    if first:
                                        self.assertEqual(words[0], b"/login")
                                        self.assertTrue(b"=password=" + password.encode() in words)
                                        first = False
                                    tls.sendall(b"\x05!done\0")
                    except ssl.SSLError:
                        if expect_login:
                            raise
                        return False

            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                seen = pool.submit(router)
                client = subprocess.run(
                    [BINARY, "hosts", "test"], stdin=subprocess.DEVNULL, capture_output=True,
                    env={**os.environ, "HOME": tmp, "MTCAP_PASSWORD": password}, timeout=10,
                )
                self.assertEqual(seen.result(), expect_login)
                self.assertEqual(client.returncode == 0, expect_login)
                if not expect_login:
                    self.assertIn(b"API-SSL handshake", client.stderr)

    def test_trusted_certificate(self):
        self.exercise("IP:127.0.0.1", True, True)

    def test_unknown_issuer(self):
        self.exercise("IP:127.0.0.1", False, False)

    def test_wrong_host(self):
        self.exercise("DNS:other.invalid", True, False)


if __name__ == "__main__":
    unittest.main()
