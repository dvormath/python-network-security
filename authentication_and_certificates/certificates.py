from __future__ import annotations

import base64
import dataclasses
import json
import os
import time
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

CertDict = dict[str, Any]


class VerificationResult(StrEnum):
    """
    Result codes for certificate verification.

    These codes provide stable, machine-readable reasons for verification
    outcomes, well-suited for error handling.
    """

    OK = "ok"
    """Certificate is valid."""

    NOT_YET_VALID = "not_yet_valid"
    """Current time is before the certificate's not_before timestamp."""

    EXPIRED = "expired"
    """Current time is after the certificate's not_after timestamp."""

    SUBJECT_MISMATCH = "subject_mismatch"
    """Certificate subject does not match the expected subject."""

    ISSUER_MISMATCH = "issuer_mismatch"
    """Certificate issuer does not match the expected issuer."""

    INVALID_CA_KEY = "invalid_ca_key"
    """The provided CA public key PEM is invalid or malformed."""

    MISSING_SIGNATURE = "missing_signature"
    """Certificate has no signature (signature_b64 is empty)."""

    INVALID_SIGNATURE_ENCODING = "invalid_signature_encoding"
    """Signature base64 encoding is malformed."""

    INVALID_SIGNATURE = "invalid_signature"
    """Cryptographic signature verification failed."""

    INVALID_SUBJECT_KEY = "invalid_subject_key"
    """Subject's public key in the certificate is invalid."""

    MALFORMED_CERTIFICATE = "malformed_certificate"
    """Certificate structure is invalid (missing fields, wrong types)."""


def canonical_json_bytes(data: dict) -> bytes:
    """
    Serializes a dictionary to canonical JSON bytes.

    Canonical JSON requirements:
      - Keys sorted alphabetically
      - No whitespace (compact separators)
      - UTF-8 encoded
      - Deterministic output for identical input

    Args:
        data: Dictionary to serialize.

    Returns:
        UTF-8 encoded bytes of the canonical JSON string.
    """

    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def load_public_key(pem: str) -> RSA.RsaKey:
    """
    Loads an RSA public key from the PEM string.

    Args:
        pem: PEM-encoded public key string.

    Returns:
        RSA key object.

    Raises:
        ValueError: If the PEM cannot be parsed as a valid RSA public key.
    """
    try:
        key = RSA.import_key(pem)
    except ValueError:
        raise ValueError("Invalid RSA public key.")
    
    if key.has_private():
        raise ValueError("Private key received instead of public key.")
    
    return key


def load_private_key(pem: str) -> RSA.RsaKey:
    """
    Loads an RSA private key from the PEM string.

    Args:
        pem: PEM-encoded private key string.

    Returns:
        RSA key object.

    Raises:
        ValueError: If the PEM cannot be parsed as a valid RSA private key.
    """

    try:
        key = RSA.import_key(pem)
    except ValueError:
        raise ValueError("Invalid RSA private key.")
    
    if not key.has_private():
        raise ValueError("Public key received instead of private key.")
    
    return key


def generate_rsa_keypair_pem(key_size: int = 2048) -> tuple[str, str]:
    """
    Generates an RSA keypair and returns them as PEM strings.

    Args:
        key_size: RSA key size in bits (default 2048).

    Returns:
        Tuple of (private_key_pem, public_key_pem).
    """
    private_key = RSA.generate(key_size)
    public_key = private_key.publickey()

    private_key_pem = private_key.export_key().decode("utf-8")
    public_key_pem = public_key.export_key().decode("utf-8")
    
    return private_key_pem, public_key_pem


@dataclass(frozen=True)
class Certificate:
    """
    X.509-like certificate structure for binding identity to public key.

    This is a simplified certificate model containing only essential fields:
      - serial: Unique identifier (UUID4 string)
      - issuer: Name of the CA that issued this certificate
      - subject: Name of the entity this certificate belongs to
      - not_before: Unix timestamp when certificate becomes valid
      - not_after: Unix timestamp when certificate expires
      - subject_public_key_pem: The subject's public key in PEM format
      - signature_b64: Base64-encoded RSA-PSS signature over TBS data
    """

    serial: str
    issuer: str
    subject: str
    not_before: int
    not_after: int
    subject_public_key_pem: str
    signature_b64: str = ""

    def tbs_dict(self) -> CertDict:
        """
        Returns the to-be-signed (TBS) portion of the certificate as a dictionary.

        This includes all fields except the signature itself.

        Returns:
            Dictionary containing all certificate fields except signature_b64.
        """
        
        return { "serial" : self.serial, 
                "issuer" : self.issuer, 
                "subject" : self.subject, 
                "not_before" : self.not_before,
                "not_after" : self.not_after, 
                "subject_public_key_pem" : self.subject_public_key_pem
                }

    def tbs_bytes(self) -> bytes:
        """
        Returns canonical JSON bytes of the TBS data for signing/verification.

        The canonical encoding ensures deterministic output:
          - Sorted keys
          - Compact separators (no whitespace)
          - UTF-8 encoding

        Returns:
            Canonical JSON bytes of the TBS dictionary.
        """

        return canonical_json_bytes(self.tbs_dict())
        

    def to_dict(self) -> CertDict:
        """
        Serializes the complete certificate to a dictionary.

        Returns:
            Dictionary representation of the certificate.
        """

        cert = self.tbs_dict()
        cert["signature_b64"] = self.signature_b64
        return cert
    

    @classmethod
    def from_dict(cls, d: CertDict) -> Certificate:
        """
        Deserializes a certificate from a dictionary.

        Args:
            d: Dictionary containing certificate fields.

        Returns:
            A `Certificate` object.

        Raises:
            KeyError: If required fields are missing.
            TypeError: If field types are incorrect.
        """
        try:
            serial = d["serial"]
            issuer = d["issuer"]
            subject = d["subject"]
            not_before = d["not_before"]
            not_after = d["not_after"]
            subject_public_key_pem = d["subject_public_key_pem"]
            signature_b64 = d["signature_b64"]

            cert = Certificate(serial, issuer, subject, not_before, not_after, subject_public_key_pem, signature_b64)
            return cert
        except KeyError:
            raise KeyError("Required fields of certificate are missing.")
        except TypeError:
            raise TypeError("Field types of dictionary are incorrect.")

        

    def to_file(self, path: str) -> None:
        """
        Saves the certificate to a JSON file.

        Args:
            path: File path to write the certificate to.
        """

        data = self.to_dict()
        cert_json = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

        with open(path, "wb") as f:
            f.write(cert_json)
        

    @classmethod
    def from_file(cls, path: str) -> Certificate:
        """
        Loads a certificate from a JSON file.

        Args:
            path: File path to read the certificate from.

        Returns:
            A `Certificate` object.

        Raises:
            FileNotFoundError: If the file does not exist.
            json.JSONDecodeError: If the file is not valid JSON.
            KeyError: If required fields are missing.
        """

        try: 
            with open(path, "r", encoding="utf-8") as f:
                cert_dict = json.load(f)
            
            cert_deserialized = cls.from_dict(cert_dict)

            return cert_deserialized
        except FileNotFoundError:
            raise FileNotFoundError("File does not exist.")
        except json.JSONDecodeError:
            raise json.JSONDecodeError("File is not valid JSON.")
        except KeyError:
            raise KeyError("Required fields are missing.")


    def summary(self) -> str:
        """
        Returns a human-readable summary of the certificate.

        Returns:
            Multi-line string summarizing certificate fields.
        """

        # Extract key info: type, size, and fingerprint
        try:
            key = RSA.import_key(self.subject_public_key_pem)
            fingerprint = SHA256.new(self.subject_public_key_pem.encode()).hexdigest()[
                :16
            ]
            key_display = f"RSA-{key.size_in_bits()} (SHA256:{fingerprint}...)"
        except Exception:
            key_display = "(invalid)"

        sig_display = (
            f"{self.signature_b64[:32]}..." if self.signature_b64 else "(none)"
        )
        return (
            f"Certificate:\n"
            f"  Serial:     {self.serial}\n"
            f"  Issuer:     {self.issuer}\n"
            f"  Subject:    {self.subject}\n"
            f"  Not Before: {self.not_before}\n"
            f"  Not After:  {self.not_after}\n"
            f"  Public Key: {key_display}\n"
            f"  Signature:  {sig_display}"
        )


class CertificateAuthority:
    """
    Root Certificate Authority for issuing and signing certificates.

    The CA holds a private RSA key used to sign certificates. The corresponding
    public key serves as the trust anchor for certificate verification.

    Attributes:
        name: The CA's distinguished name (used as issuer in certificates).
    """

    def __init__(self, name: str = "RootCA", key_size: int = 2048) -> None:
        """
        Initializes the Certificate Authority with a new RSA keypair.

        Args:
            name: The CA's name (will appear as issuer in certificates).
            key_size: RSA key size in bits (default 2048).
        """

        self._name = name
        self._private_key = RSA.generate(key_size)
        self._issued_serials: set[str] = set()

    @property
    def name(self) -> str:
        """The CA's distinguished name (used as issuer in certificates)."""

        return self._name

    def export_public_key_pem(self) -> str:
        """
        Exports the CA's public key in PEM format.

        This public key is the trust anchor. Anyone who wants to verify
        certificates issued by this CA needs this key.

        Returns:
            PEM-encoded public key string.
        """

        return self._private_key.publickey().export_key("PEM").decode("utf-8")

    def issue_certificate(
        self,
        subject: str,
        subject_public_key_pem: str,
        validity_seconds: int = 3600,
        *,
        now: int | None = None,
    ) -> Certificate:
        """
        Issues a new certificate for the given subject.

        The CA validates the inputs, creates a certificate with the specified
        validity period, and signs it using RSA-PSS with SHA-256.

        Args:
            subject: The entity name (e.g., "serverX", "clientX").
            subject_public_key_pem: The subject's public key in PEM format.
            validity_seconds: Certificate validity duration (default 1 hour).
            now: Optional override for current time (unix seconds).

        Returns:
            A signed `Certificate` object.

        Raises:
            ValueError: If inputs are invalid (empty subject, bad key, etc.).
        """
        if len(subject) == 0:
            raise ValueError("Subject must not be an empty string.")
        if validity_seconds <= 0:
            raise ValueError("Validity_seconds must be a positive integer.")
        try:
            load_public_key(subject_public_key_pem)
        except ValueError:
            raise ValueError("Invalid subject public key.")

        serial = str(uuid.uuid4())
        while serial in self._issued_serials:
            serial = str(uuid.uuid4())
        self._issued_serials.add(serial)

        if now is None:
            current_time = int(time.time())  
        else:
            current_time = now

        cert_unsigned = Certificate(serial=serial,
                                    issuer=self.name, 
                                    subject=subject, 
                                    not_before=current_time, 
                                    not_after=current_time + validity_seconds,
                                    subject_public_key_pem=subject_public_key_pem,
                                    signature_b64="")
        
        h = SHA256.new(cert_unsigned.tbs_bytes())
        signature = pss.new(self._private_key).sign(h)
        signature_b64 = base64.b64encode(signature).decode("utf-8")

        cert_signed = Certificate(serial=serial,
                                    issuer=self.name, 
                                    subject=subject, 
                                    not_before=current_time, 
                                    not_after=current_time + validity_seconds,
                                    subject_public_key_pem=subject_public_key_pem,
                                    signature_b64=signature_b64)
        
        return cert_signed


def verify_certificate(
    cert: Certificate,
    ca_public_key_pem: str,
    *,
    now: int | None = None,
    expected_subject: str | None = None,
    expected_issuer: str | None = None,
) -> tuple[bool, VerificationResult]:
    """
    Verifies a certificate against a CA's public key.

    Performs the following checks in order:
      1. Certificate structure validity
      2. Signature presence
      3. Time validity (not_before <= now <= not_after)
      4. Subject match (if expected_subject provided)
      5. Issuer match (if expected_issuer provided)
      6. Cryptographic signature verification

    Args:
        cert: The certificate to verify.
        ca_public_key_pem: The CA's public key in PEM format.
        now: Optional override for current time (unix seconds).
        expected_subject: If provided, verify certificate subject matches.
        expected_issuer: If provided, verify certificate issuer matches.

    Returns:
        Tuple of (is_valid: bool, result: `VerificationResult`):
          - On success: (True, `VerificationResult.OK`).
          - On failure: (False, `VerificationResult.<reason>`).

    See `VerificationResult` enum for all possible result codes.
    """
    # Check 1: MALFORMED_CERTIFICATE
    if (not isinstance(cert.serial, str) 
        or not isinstance(cert.issuer, str) 
        or not isinstance(cert.subject, str) 
        or not isinstance(cert.subject_public_key_pem, str) 
        or not isinstance(cert.signature_b64, str)):
        return False, VerificationResult.MALFORMED_CERTIFICATE
    if (not isinstance(cert.not_before, (int, float))
        or not isinstance(cert.not_after, (int, float))):
        return False, VerificationResult.MALFORMED_CERTIFICATE
    if (cert.not_before > cert.not_after):
        return False, VerificationResult.MALFORMED_CERTIFICATE
    
    # Check 2: Signature Presence - MISSING_SIGNATURE
    if not cert.signature_b64:
        return False, VerificationResult.MISSING_SIGNATURE

    # Check 3: Time Validity - EXPIRED/NOT_YET_VALID
    if now is None:
        now = int(time.time())

    if (now < cert.not_before):
        return False, VerificationResult.NOT_YET_VALID
    if (now > cert.not_after):
        return False, VerificationResult.EXPIRED
    
    # Check 4: Subject Match - SUBJECT_MISMATCH
    if expected_subject is not None and cert.subject != expected_subject:
        return False, VerificationResult.SUBJECT_MISMATCH
    
    # Check 5: Issuer Match - ISSUER_MISMATCH
    if expected_issuer is not None and cert.issuer != expected_issuer:
        return False, VerificationResult.ISSUER_MISMATCH
    
    # Check 6: Cryptographic signature verification
    try:
        ca_public_key = load_public_key(ca_public_key_pem)
    except ValueError:
        return False, VerificationResult.INVALID_CA_KEY

    try:
        signature = base64.b64decode(cert.signature_b64, validate=True)
    except Exception:
        return False, VerificationResult.INVALID_SIGNATURE_ENCODING

    try:
        load_public_key(cert.subject_public_key_pem)
    except ValueError:
        return False, VerificationResult.INVALID_SUBJECT_KEY

    h = SHA256.new(cert.tbs_bytes())

    try:
        pss.new(ca_public_key).verify(h, signature)
    except (ValueError, TypeError):
        return False, VerificationResult.INVALID_SIGNATURE
    
    return True, VerificationResult.OK


    



if __name__ == "__main__":
    CERT_FILE = "test_cert.json"
    TEST_TIME = 1_000_000  # Fixed time for deterministic tests

    def print_pass_fail(name: str, passed: bool) -> None:
        """Print a test result with PASS/FAIL status."""

        status = "PASS" if passed else "FAIL"
        print(f"  {name:<28} {status}")

    # Setup
    ca = CertificateAuthority("TestCA")
    ca_pub_pem = ca.export_public_key_pem()
    _, subject_pub_pem = generate_rsa_keypair_pem()

    cert = ca.issue_certificate(
        "TestSubject", subject_pub_pem, validity_seconds=3600, now=TEST_TIME
    )

    print(cert.summary())
    print()

    # Verification Result Tests
    print("Verification Result Codes:")

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("OK", valid and result == VerificationResult.OK)

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME - 1)
    print_pass_fail("NOT_YET_VALID", result == VerificationResult.NOT_YET_VALID)

    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 9999999)
    print_pass_fail("EXPIRED", result == VerificationResult.EXPIRED)

    valid, result = verify_certificate(
        cert, ca_pub_pem, now=TEST_TIME + 1000, expected_subject="WrongSubject"
    )
    print_pass_fail("SUBJECT_MISMATCH", result == VerificationResult.SUBJECT_MISMATCH)

    valid, result = verify_certificate(
        cert, ca_pub_pem, now=TEST_TIME + 1000, expected_issuer="WrongIssuer"
    )
    print_pass_fail("ISSUER_MISMATCH", result == VerificationResult.ISSUER_MISMATCH)

    valid, result = verify_certificate(cert, "not a valid pem", now=TEST_TIME + 1000)
    print_pass_fail("INVALID_CA_KEY", result == VerificationResult.INVALID_CA_KEY)

    unsigned_cert = dataclasses.replace(cert, signature_b64="")
    valid, result = verify_certificate(unsigned_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("MISSING_SIGNATURE", result == VerificationResult.MISSING_SIGNATURE)

    bad_sig_cert = dataclasses.replace(cert, signature_b64="not valid base64!!!")
    valid, result = verify_certificate(bad_sig_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail(
        "INVALID_SIGNATURE_ENCODING",
        result == VerificationResult.INVALID_SIGNATURE_ENCODING,
    )

    tampered_cert = dataclasses.replace(cert, subject="TAMPERED")
    valid, result = verify_certificate(tampered_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("INVALID_SIGNATURE", result == VerificationResult.INVALID_SIGNATURE)

    bad_key_cert = dataclasses.replace(cert, subject_public_key_pem="not a valid pem")
    valid, result = verify_certificate(bad_key_cert, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail(
        "INVALID_SUBJECT_KEY", result == VerificationResult.INVALID_SUBJECT_KEY
    )

    malformed_cert = Certificate(
        serial="test",
        issuer="TestCA",
        subject="TestSubject",
        not_before=1000,
        not_after=500,
        subject_public_key_pem=subject_pub_pem,
        signature_b64="dGVzdA==",
    )
    valid, result = verify_certificate(malformed_cert, ca_pub_pem, now=750)
    print_pass_fail(
        "MALFORMED_CERTIFICATE", result == VerificationResult.MALFORMED_CERTIFICATE
    )

    # Serialization Tests
    print("\nSerialization:")

    cert_dict = cert.to_dict()
    cert_restored = Certificate.from_dict(cert_dict)
    valid, result = verify_certificate(cert_restored, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("Dict Round-trip Valid", valid and result == VerificationResult.OK)

    cert.to_file(CERT_FILE)
    cert_from_file = Certificate.from_file(CERT_FILE)
    valid, result = verify_certificate(cert_from_file, ca_pub_pem, now=TEST_TIME + 1000)
    print_pass_fail("File Round-trip Valid", valid and result == VerificationResult.OK)
    os.remove(CERT_FILE)

    tbs1 = cert.tbs_bytes()
    tbs2 = cert_restored.tbs_bytes()
    print_pass_fail("TBS Bytes Deterministic", tbs1 == tbs2)

    # Attack Scenarios
    print("\nAttack Scenarios:")

    # Attack 1: Attacker modifies certificate content (e.g., swaps in their public key)
    _, attacker_pub_pem = generate_rsa_keypair_pem()
    key_swapped_cert = dataclasses.replace(
        cert, subject_public_key_pem=attacker_pub_pem
    )
    valid, result = verify_certificate(
        key_swapped_cert, ca_pub_pem, now=TEST_TIME + 1000
    )
    print_pass_fail(
        "Tampered Public Key", result == VerificationResult.INVALID_SIGNATURE
    )

    # Attack 2: Attacker creates fake cert signed with attacker's key, claims trusted CA
    attacker_ca = CertificateAuthority("AttackerCA")
    fake_cert = attacker_ca.issue_certificate(
        "TestSubject", attacker_pub_pem, validity_seconds=3600, now=TEST_TIME
    )

    # Attacker claims this was issued by "TestCA" (the real CA)
    fake_cert_wrong_issuer = dataclasses.replace(fake_cert, issuer="TestCA")
    valid, result = verify_certificate(
        fake_cert_wrong_issuer, ca_pub_pem, now=TEST_TIME + 1000
    )
    print_pass_fail("Fake CA Signature", result == VerificationResult.INVALID_SIGNATURE)

    # Attack 3: Attacker substitutes their own valid cert when asked for victim's cert
    attacker_cert = ca.issue_certificate(
        "Attacker", attacker_pub_pem, validity_seconds=3600, now=TEST_TIME
    )
    valid, result = verify_certificate(
        attacker_cert, ca_pub_pem, now=TEST_TIME + 1000, expected_subject="TestSubject"
    )
    print_pass_fail(
        "Certificate Substitution", result == VerificationResult.SUBJECT_MISMATCH
    )

    # Boundary Conditions
    print("\nBoundary Conditions:")

    # Valid at exact not_before time (edge case: should be valid)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME)
    print_pass_fail("Valid at Not Before", valid and result == VerificationResult.OK)

    # Valid at exact not_after time (edge case: should be valid)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 3600)
    print_pass_fail("Valid at Not After", valid and result == VerificationResult.OK)

    # One second after not_after (should be expired)
    valid, result = verify_certificate(cert, ca_pub_pem, now=TEST_TIME + 3601)
    print_pass_fail("Expired at Not After+1", result == VerificationResult.EXPIRED)

    # CA Behavior
    print("\nCA Behavior:")

    # CA rejects empty subject
    try:
        ca.issue_certificate("", subject_pub_pem, validity_seconds=3600)
        print_pass_fail("Rejects Empty Subject", False)
    except ValueError:
        print_pass_fail("Rejects Empty Subject", True)

    # CA rejects invalid public key
    try:
        ca.issue_certificate("Test", "not a valid key", validity_seconds=3600)
        print_pass_fail("Rejects Invalid Key", False)
    except ValueError:
        print_pass_fail("Rejects Invalid Key", True)

    # Serial numbers are unique
    cert2 = ca.issue_certificate(
        "Subject2", subject_pub_pem, validity_seconds=3600, now=TEST_TIME
    )
    print_pass_fail("Unique Serial Numbers", cert.serial != cert2.serial)
