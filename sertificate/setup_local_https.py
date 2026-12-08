import os
import socket
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


BASE_DIR = Path(os.environ.get("SENTINEL_HTTPS_BASE_DIR", Path(__file__).resolve().parent)).resolve()
CERT_DIR = BASE_DIR / "certs"
LOCAL_DATA = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
CA_DIR = LOCAL_DATA / "KasaLocalCA"
CA_KEY_FILE = CA_DIR / "root-key.pem"
CA_CERT_FILE = CA_DIR / "root.cer"
SERVER_CERT_FILE = CERT_DIR / "localhost.crt"
SERVER_KEY_FILE = CERT_DIR / "localhost-key.pem"


def certificate_is_current(certificate):
    now = datetime.now(timezone.utc)
    return certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc


def load_or_create_ca():
    CA_DIR.mkdir(parents=True, exist_ok=True)
    key_exists = CA_KEY_FILE.exists()
    certificate_exists = CA_CERT_FILE.exists()
    if key_exists != certificate_exists:
        raise RuntimeError("Yerel CA dosyalarından yalnızca biri var; güvenli kurulum için dosyaları kontrol edin.")

    if key_exists:
        private_key = serialization.load_pem_private_key(CA_KEY_FILE.read_bytes(), password=None)
        certificate = x509.load_der_x509_certificate(CA_CERT_FILE.read_bytes())
        key_public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cert_public_bytes = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if key_public_bytes != cert_public_bytes:
            raise RuntimeError("Yerel CA sertifikası ile özel anahtarı eşleşmiyor.")
        if certificate_is_current(certificate):
            return private_key, certificate

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kasa Local Development CA")])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    CA_KEY_FILE.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CA_CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
    return private_key, certificate


def local_certificate_names():
    hostname = socket.gethostname()
    dns_names = {"localhost"}
    if hostname:
        dns_names.add(hostname)

    ip_addresses = {ip_address("127.0.0.1"), ip_address("::1")}
    if hostname:
        try:
            for result in socket.getaddrinfo(hostname, None):
                ip_addresses.add(ip_address(result[4][0].split("%", 1)[0]))
        except (OSError, ValueError):
            pass
    return sorted(dns_names), sorted(ip_addresses, key=lambda address: (address.version, int(address)))


def create_server_certificate(ca_key, ca_certificate):
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dns_names, ip_addresses = local_certificate_names()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(name) for name in dns_names]
                + [x509.IPAddress(address) for address in ip_addresses]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    SERVER_KEY_FILE.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    SERVER_CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def server_certificate_matches_ca(ca_certificate):
    if not SERVER_CERT_FILE.is_file() or not SERVER_KEY_FILE.is_file():
        return False
    try:
        server_certificate = x509.load_pem_x509_certificate(SERVER_CERT_FILE.read_bytes())
        server_key = serialization.load_pem_private_key(SERVER_KEY_FILE.read_bytes(), password=None)
        authority_key_id = server_certificate.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        ca_subject_key_id = ca_certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        subject_alt_names = server_certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except (ValueError, x509.ExtensionNotFound):
        return False

    try:
        server_certificate.verify_directly_issued_by(ca_certificate)
    except (InvalidSignature, ValueError):
        return False

    server_public_bytes = server_certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_public_bytes = server_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if server_public_bytes != key_public_bytes or not certificate_is_current(server_certificate):
        return False

    dns_names, ip_addresses = local_certificate_names()
    return (
        server_certificate.issuer == ca_certificate.subject
        and authority_key_id == ca_subject_key_id
        and all(x509.DNSName(name) in subject_alt_names for name in dns_names)
        and all(x509.IPAddress(address) in subject_alt_names for address in ip_addresses)
    )


def trust_local_ca(certificate):
    if os.name != "nt":
        raise RuntimeError("Bu kurulum betiği Windows'un kullanıcı sertifika deposu içindir.")
    trusted = {
        encoded
        for encoded, encoding, _ in ssl.enum_certificates("ROOT")
        if encoding == "x509_asn"
    }
    if certificate.public_bytes(serialization.Encoding.DER) in trusted:
        return
    result = subprocess.run(
        ["certutil", "-user", "-addstore", "-f", "Root", str(CA_CERT_FILE)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"Windows kullanıcı sertifika deposuna eklenemedi: {result.stderr.strip()}")


def main():
    ca_key, ca_certificate = load_or_create_ca()
    trust_local_ca(ca_certificate)
    if not server_certificate_matches_ca(ca_certificate):
        create_server_certificate(ca_key, ca_certificate)
    print("Yerel HTTPS hazır.")
    print(f"Sertifika: {SERVER_CERT_FILE}")
    print(f"Gizli sertifika anahtarı: {SERVER_KEY_FILE}")
    print(f"Güvenilen yerel CA: {CA_CERT_FILE}")


if __name__ == "__main__":
    main()