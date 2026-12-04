
import ssl

import requests

from urllib3.exceptions import MaxRetryError
from urllib3.exceptions import SSLError as Urllib3SSLError
from urllib3.util.ssl_match_hostname import CertificateError

from security_scanner import scanner as s


def test_hostname_mismatch_through_urllib3_wrappers():
    mismatch = CertificateError("hostname mismatch")

    wrapped = MaxRetryError(
        None,
        "/",
        reason=Urllib3SSLError(mismatch),
    )

    error = requests.exceptions.SSLError(wrapped)

    assert s._is_certificate_verification_error(error)


def test_hostname_mismatch_in_exception_context():
    mismatch = CertificateError("hostname mismatch")
    error = requests.exceptions.SSLError("TLS connection failed")
    error.__context__ = mismatch

    assert s._is_certificate_verification_error(error)


def test_generic_ssl_error_is_not_certificate_failure():
    error = requests.exceptions.SSLError(
        ssl.SSLError("handshake failure")
    )

    assert not s._is_certificate_verification_error(error)


def test_text_alone_is_not_certificate_proof():
    error = requests.exceptions.SSLError(
        "Certificate verification failed"
    )

    assert not s._is_certificate_verification_error(error)
