"""A gateway console with a certificate from our console CA is held to it.

Somebody else's network may sit between this pod and the gateway, so a
gateway that holds a console certificate (the caller says which name, as
X-Gateway-Ui-Verify) must present that certificate, from the console CA, for
that name. One that holds none is still taken as offered. With no console CA
configured, a request naming a certificate is refused, not downgraded. A real TLS server here, not a stub, because the point is what the
handshake accepts.
"""

import datetime
import os
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


from fastapi.testclient import TestClient  # noqa: E402

from wg_gateway_link import app as gwlink  # noqa: E402
from wg_gateway_link import device_http  # noqa: E402
from wg_gateway_link.auth import caller  # noqa: E402

gwlink.app.dependency_overrides[caller] = lambda: None
client = TestClient(gwlink.app)

NOW = datetime.datetime.now(datetime.timezone.utc)
EUI = '0000000000000013'
WORK = tempfile.mkdtemp()


def make_ca(name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - datetime.timedelta(minutes=5))
            .not_valid_after(NOW + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def console(ca_key, ca_cert, name):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, EUI)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - datetime.timedelta(minutes=5))
            .not_valid_after(NOW + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)
    return path


class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *args):
        pass


def serve(key, cert):
    """An HTTPS server on 127.0.0.1 holding `cert`; its port."""
    server = HTTPServer(('127.0.0.1', 0), Hello)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    context.load_cert_chain(write(os.path.join(WORK, f'{server.server_port}.pem'), pem))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def ask(port, verify):
    return client.get(
        f'/gateways/{EUI}/ui/api/health',
        # With its model: only a gateway holds a console certificate, and a
        # target without one is a LAN device's UI, which skips the named pool.
        headers={'X-Gateway-Host': '127.0.0.1', 'X-Gateway-Ui-Port': str(port),
                 'X-Gateway-Ui-Scheme': 'https', 'X-Gateway-Ui-Verify': verify,
                 'X-Gateway-Model': 'openwrt'}).status_code


def run():
    gwlink.check_reachable = lambda host: host
    ca_key, ca_cert = make_ca('test console CA')
    device_http.CONSOLE_CA = write(os.path.join(WORK, 'console-ca.pem'),
                              ca_cert.public_bytes(serialization.Encoding.PEM))
    signed = serve(*console(ca_key, ca_cert, f'{EUI}.gateway.internal'))
    other_key, other_cert = make_ca('somebody else')
    impostor = serve(*console(other_key, other_cert, f'{EUI}.gateway.internal'))
    neighbour = serve(*console(ca_key, ca_cert, '0000000000000014.gateway.internal'))

    assert ask(signed, f'{EUI}.gateway.internal') == 200, 'its own signed console was refused'
    assert ask(impostor, f'{EUI}.gateway.internal') == 502, 'a console from another CA was taken'
    assert ask(neighbour, f'{EUI}.gateway.internal') == 502, "another gateway's certificate was taken"
    assert ask(impostor, '') == 200, 'a gateway with no certificate from us must still answer'
    assert device_http.console_name('evil.example') is None, 'only <eui>.gateway.internal is a name'
    device_http.CONSOLE_CA = None
    assert ask(signed, f'{EUI}.gateway.internal') == 409, 'no CA, and the check was skipped'
    assert ask(impostor, '') == 200
    print('console tls: ok')


if __name__ == '__main__':
    run()
