import os
from typing import Tuple, Union

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import HMAC, SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Random.random import randrange
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import pad, unpad

MODES_MAP = {
    "ECB": AES.MODE_ECB,
    "CBC": AES.MODE_CBC,
    "CTR": AES.MODE_CTR,
    "CFB": AES.MODE_CFB,
    "OFB": AES.MODE_OFB,
}


class AESEncryption:
    """Encrypts/decrypts messages using AES encryption with the given key using the specified mode of operation."""

    def __init__(self, key: bytes, mode: str = "CBC") -> None:
        if mode not in MODES_MAP:
            raise ValueError("Invalid mode of operation specified.")

        self.key, self.mode = key, mode

    @classmethod
    def from_nbits(cls, nbits: int = 256, mode: str = "CBC"):
        """Creates an AES encryption object with a new key with the given number of bits."""
        key = get_random_bytes(nbits // 8)
        return cls(key, mode)

    def encrypt(self, message: bytes) -> bytes:
        """Encrypts the given message using AES."""
        mode = MODES_MAP[self.mode]

        if self.mode == "ECB":
            message = pad(message, AES.block_size)
            cipher = AES.new(self.key, mode)
            ct = cipher.encrypt(message)
            return ct
        
        if self.mode == "CBC":
            message = pad(message, AES.block_size)
            cipher = AES.new(self.key, mode)
            iv = cipher.iv
            ct = cipher.encrypt(message)
            return iv + ct
        
        if self.mode in ("CFB", "OFB"):
            cipher = AES.new(self.key, mode)
            iv = cipher.iv
            ct = cipher.encrypt(message)
            return iv + ct
        
        if self.mode == "CTR":
            nonce = get_random_bytes(8)
            cipher = AES.new(self.key, mode, nonce=nonce)
            ct = cipher.encrypt(message)
            return nonce + ct

    def decrypt(self, message: bytes) -> bytes:
        """Decrypts the given message using AES."""
        mode = MODES_MAP[self.mode]

        try:
            if self.mode == "ECB":
                ct = message
                cipher = AES.new(self.key, mode)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                return pt

            if self.mode == "CBC":
                iv = message[:AES.block_size]
                ct = message[AES.block_size:]
                cipher = AES.new(self.key, mode, iv=iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                return pt
            
            if self.mode in ("CFB", "OFB"):
                iv = message[:AES.block_size]
                ct = message[AES.block_size:]
                cipher = AES.new(self.key, mode, iv=iv)
                pt = cipher.decrypt(ct)
                return pt
            
            if self.mode == "CTR":
                nonce = message[:8]
                ct = message[8:]
                cipher = AES.new(self.key, mode, nonce=nonce)
                pt = cipher.decrypt(ct)
                return pt
            
        except (ValueError, KeyError):
            print("Incorrect decryption.")
        
class AESEncryptionWithAuthentication:
    """
    Encrypts/decrypts messages using AES encryption and authenticates them using an attached
    MAC tag (HMAC with SHA256) with the given keys using the specified mode of operation.
    """

    def __init__(self, key_aes: bytes, key_hmac: bytes, mode: str = "CBC") -> None:
        if mode not in MODES_MAP:
            raise ValueError("Invalid mode of operation specified.")

        self.key_aes, self.key_hmac, self.mode = key_aes, key_hmac, mode

    @classmethod
    def from_nbits(cls, nbits: int = 256, mode: str = "CBC"):
        """Creates an AES encryption with authentication object with new keys with the given number of bits."""
        key = get_random_bytes(nbits // 8)
        hmac_key = get_random_bytes(nbits // 8)
        return cls(key, hmac_key, mode)

    def encrypt(self, message: bytes) -> bytes:
        """Encrypts the given message using AES and attaches a MAC tag."""
        mode = MODES_MAP[self.mode]

        if self.mode == "ECB":
            message = pad(message, AES.block_size)
            cipher = AES.new(self.key_aes, mode)
            ct = cipher.encrypt(message)
            
            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(ct)
            tag = h.digest()

            return ct + tag
        
        if self.mode == "CBC":
            message = pad(message, AES.block_size)
            cipher = AES.new(self.key_aes, mode)
            iv = cipher.iv
            ct = cipher.encrypt(message)
            block = iv + ct

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            tag = h.digest()

            return block + tag
        
        if self.mode in ("CFB", "OFB"):
            cipher = AES.new(self.key_aes, mode)
            iv = cipher.iv
            ct = cipher.encrypt(message)
            block = iv + ct

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            tag = h.digest()

            return block + tag
        
        if self.mode == "CTR":
            nonce = get_random_bytes(8)
            cipher = AES.new(self.key_aes, mode, nonce=nonce)
            ct = cipher.encrypt(message)
            block = nonce + ct

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            tag = h.digest()

            return block + tag

    def decrypt(self, message: bytes) -> bytes:
        """
        Decrypts the given message using AES and authenticates it using the attached MAC tag.
        Raises a `ValueError` if the message has been tampered with.
        """
        mode = MODES_MAP[self.mode]
        tag_length = SHA256.digest_size

        if self.mode == "ECB":
            ct = message[:-tag_length]
            tag = message[-tag_length:]

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(ct)
            try:
                h.verify(tag)   # only thing that should raise on tamper
            except ValueError:
                raise ValueError("Message has been tampered with.")

            cipher = AES.new(self.key_aes, mode)
            pt = unpad(cipher.decrypt(ct), AES.block_size) 
            return pt
        
        if self.mode == "CBC":
            block = message[:-tag_length]
            tag = message[-tag_length:]

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            try:
                h.verify(tag)   # only thing that should raise on tamper
            except ValueError:
                raise ValueError("Message has been tampered with.")

            iv = block[:AES.block_size]
            ct = block[AES.block_size:]

            cipher = AES.new(self.key_aes, mode, iv=iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size) 
            return pt
        
        if self.mode in ("CFB", "OFB"):
            block = message[:-tag_length]
            tag = message[-tag_length:]

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            try:
                h.verify(tag)   # only thing that should raise on tamper
            except ValueError:
                raise ValueError("Message has been tampered with.")

            iv = block[:AES.block_size]
            ct = block[AES.block_size:]

            cipher = AES.new(self.key_aes, mode, iv=iv)
            pt = cipher.decrypt(ct)
            return pt
        
        if self.mode == "CTR":
            block = message[:-tag_length]
            tag = message[-tag_length:]

            h = HMAC.new(self.key_hmac, digestmod=SHA256)
            h.update(block)
            try:
                h.verify(tag)   # only thing that should raise on tamper
            except ValueError:
                raise ValueError("Message has been tampered with.")

            nonce = block[:8]
            ct = block[8:]

            cipher = AES.new(self.key_aes, mode, nonce=nonce)
            pt = cipher.decrypt(ct)
            return pt

class RSAEncryption:
    """Encrypts/decrypts messages using RSA encryption with the given key."""

    def __init__(self, key: RSA.RsaKey) -> None:
        self.key = key

    @classmethod
    def from_nbits(cls, nbits: int = 2048):
        """Creates an RSA encryption object with a new key with the given number of bits."""
        key = RSA.generate(nbits)
        return cls(key)

    @classmethod
    def from_file(cls, filename: str, passphrase: str = None):
        """Creates an RSA encryption object with a key loaded from the given file."""
        with open(filename, "rb") as f:
            data = f.read()

        key = RSA.import_key(data, passphrase=passphrase)
        return cls(key)
      
    def to_file(self, filename: str, passphrase: str = None):
        """Saves this RSA encryption object's key to the given file."""
        data = self.key.export_key(passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC")

        with open(filename, "wb") as f:
            f.write(data)

    def encrypt(self, message: bytes) -> bytes:
        """Encrypts the given message using RSA."""
        # Can compress this function more (along with other functions) however I prefer to have it "expanded" to demonstrate the logic more.
        recipient_key = self.key.publickey()
        cipher = PKCS1_OAEP.new(recipient_key)
        ct = cipher.encrypt(message)

        return ct

    def decrypt(self, message: bytes) -> bytes:
        """Decrypts the given message using RSA."""
        ct = message
        if self.key.has_private():
            cipher = PKCS1_OAEP.new(self.key)
            pt = cipher.decrypt(ct)
            return pt
        else:
            raise ValueError("Private key missing.")


class HybridEncryption:
    """Uses RSA and AES encryption (hybrid cryptosystem) to encrypt (large) messages."""

    def __init__(self, rsa: RSAEncryption) -> None:
        self.rsa = rsa

    def encrypt(self, message: bytes) -> Tuple[bytes, bytes]:
        """
        Encrypts the given message using a hybrid cryptosystem (AES and RSA).
        Returns the encrypted message and the encrypted symmetric key.
        """
        aes = AESEncryption.from_nbits(256)
        encrypted_message = aes.encrypt(message)
        encrypted_key = self.rsa.encrypt(aes.key)

        return encrypted_message, encrypted_key

    def decrypt(self, message: bytes, message_key: bytes) -> bytes:
        """
        Decrypts the given message using a hybrid cryptosystem (AES and RSA).
        Requires the encrypted symmetric key that the message was encrypted with.
        """
        decrypted_key = self.rsa.decrypt(message_key)
        cipher = AESEncryption(decrypted_key, "CBC")
        pt = cipher.decrypt(message)
        
        return pt


class DigitalSignature:
    """Uses RSA encryption and SHA-256 hashing to create/verify digital signatures."""

    def __init__(self, rsa: RSAEncryption) -> None:
        self.rsa = rsa

    def sign(self, message: bytes) -> bytes:
        """Signs the given message using RSA and SHA-256 and returns the digital signature."""

        h = SHA256.new(message)
        sig = pkcs1_15.new(self.rsa.key).sign(h)

        return sig

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verifies the digital signature of the given message using RSA and SHA-256."""
        h = SHA256.new(message)
        try:
            pkcs1_15.new(self.rsa.key.publickey()).verify(h, signature)
            return True
        except (ValueError, TypeError):
            return False


class DiffieHellmanKeyExchange:
    """
    Implements Diffie-Hellman key exchange to establish a shared secret
    between two parties over an insecure channel.
    """

    # RFC 3526 - 2048-bit MODP Group 14
    # Reference: https://datatracker.ietf.org/doc/html/rfc3526#section-3
    DEFAULT_P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
        16,
    )

    DEFAULT_G = 2

    def __init__(self, p: Union[int, None] = None, g: Union[int, None] = None) -> None:
        self.p = p if p is not None else self.DEFAULT_P
        self.g = g if g is not None else self.DEFAULT_G
        self._private_key, self._public_key = None, None

    @property
    def public_key(self) -> int:
        """
        Returns the public key.
        Raises `ValueError` if the key pair has not been generated yet.
        """

        if self._public_key is None:
            raise ValueError(
                "Key pair not generated yet - call `generate_keypair` first."
            )

        return self._public_key

    def generate_keypair(self) -> int:
        """Generates a private/public key pair and returns the public key."""
        self.private_key = randrange(2, self.p - 2)
        public_key = pow(self.g, self.private_key, self.p)
        
        return public_key

    def compute_shared_secret(self, other_public_key: int) -> bytes:
        """
        Computes the shared secret using the other party's public key.
        Raises `ValueError` if the key pair has not been generated yet.
        Returns the raw shared secret as bytes.
        """

        if not hasattr(self, "private_key"):
            raise ValueError("Key pair has not been generated yet.")
    
        shared_secret = pow(other_public_key, self.private_key, self.p)
        length = (shared_secret.bit_length() + 7) // 8
        return shared_secret.to_bytes(length, "big")


    def derive_key(self, other_public_key: int, nbits: int = 256) -> bytes:
        """
        Derives a symmetric key with the given number of bits from the shared secret using SHA-256.
        Raises `ValueError` if the key pair has not been generated yet.
        """
        if not hasattr(self, "private_key"):
            raise ValueError("Key pair has not been generated yet.")
        
        shared_secret = self.compute_shared_secret(other_public_key=other_public_key)
        digest = SHA256.new(shared_secret).digest()
        return digest[: nbits // 8]



if __name__ == "__main__":
    # Messages and Keys
    MESSAGE = b"This is a test message."
    MESSAGE_LONG = get_random_bytes(100_000)
    LOREM = "lorem.txt"

    RSA_KEY = "rsa_key.pem"
    RSA_KEY_TEST = "rsa_key_test.pem"
    RSA_SIG = "rsa_sig.pem"
    RSA_PASSPHRASE = "123456"

    # AES
    for mode in MODES_MAP:
        aes = AESEncryption.from_nbits(256, mode)
        encrypted_msg = aes.encrypt(MESSAGE)
        decrypted_msg = aes.decrypt(encrypted_msg)
        print(f"[AES] {mode} Successfully Decrypted:", MESSAGE == decrypted_msg)

    # AES with Authentication
    for mode in MODES_MAP:
        aes_auth = AESEncryptionWithAuthentication.from_nbits(256, mode)
        encrypted_msg = aes_auth.encrypt(MESSAGE)
        decrypted_msg = aes_auth.decrypt(encrypted_msg)
        print(f"[AES-AUTH] {mode} Successfully Decrypted:", MESSAGE == decrypted_msg)

    aes_auth = AESEncryptionWithAuthentication.from_nbits(256)
    encrypted_msg = aes_auth.encrypt(MESSAGE_LONG)

    modified_msg = bytearray(encrypted_msg)
    modified_msg[1000] ^= 0xFF  # invert bits of byte
    modified_msg = bytes(modified_msg)

    try:
        aes_auth.decrypt(modified_msg)
        errored = False
    except ValueError:
        errored = True

    print("[AES-AUTH] Modified Fails Decryption:", errored)

    # RSA
    rsa = RSAEncryption.from_file(RSA_KEY, RSA_PASSPHRASE)
    encrypted_msg = rsa.encrypt(MESSAGE)
    decrypted_msg = rsa.decrypt(encrypted_msg)
    print("[RSA] Successfully Decrypted:", MESSAGE == decrypted_msg)

    rsa.to_file(RSA_KEY_TEST, RSA_PASSPHRASE)
    rsa_test = RSAEncryption.from_file(RSA_KEY_TEST, RSA_PASSPHRASE)
    print("[RSA] Successfully Imported/Exported:", rsa.key == rsa_test.key)
    os.remove(RSA_KEY_TEST)

    # Hybrid
    with open(LOREM, "rb") as f:
        lorem = f.read()

    hybrid = HybridEncryption(rsa)
    encrypted_msg, encrypted_msg_key = hybrid.encrypt(lorem)
    decrypted_msg = hybrid.decrypt(encrypted_msg, encrypted_msg_key)
    print("[HYBRID] Successfully Decrypted:", decrypted_msg == lorem)

    # Digital Signature
    signer = DigitalSignature(RSAEncryption.from_file(RSA_SIG, RSA_PASSPHRASE))
    encrypted_msg, encrypted_msg_key = hybrid.encrypt(MESSAGE_LONG)
    msg_signature = signer.sign(encrypted_msg)

    modified_msg = bytearray(encrypted_msg)
    modified_msg[1000] ^= 0xFF  # invert bits of byte
    modified_msg = bytes(modified_msg)

    print("[SIG] Original Valid:", signer.verify(encrypted_msg, msg_signature))
    print("[SIG] Modified NOT Valid:", not signer.verify(modified_msg, msg_signature))

    decrypted_msg = hybrid.decrypt(encrypted_msg, encrypted_msg_key)
    print("[SIG] Original Successfully Decrypted:", MESSAGE_LONG == decrypted_msg)

    decrypted_msg = hybrid.decrypt(modified_msg, encrypted_msg_key)
    print("[SIG] Modified Fails Decryption:", MESSAGE_LONG != decrypted_msg)

    # Diffie-Hellman Key Exchange
    entity_a = DiffieHellmanKeyExchange()
    entity_b = DiffieHellmanKeyExchange()
    entity_a_public = entity_a.generate_keypair()
    entity_b_public = entity_b.generate_keypair()

    # Both parties compute the shared secret using the other's public key.
    entity_a_key = entity_a.derive_key(entity_b_public)
    entity_b_key = entity_b.derive_key(entity_a_public)
    print("[DH] Shared Keys Match:", entity_a_key == entity_b_key)

    # Use the derived key for AES encryption.
    aes_entity_a = AESEncryption(entity_a_key)
    aes_entity_b = AESEncryption(entity_b_key)

    encrypted_msg = aes_entity_a.encrypt(MESSAGE)
    decrypted_msg = aes_entity_b.decrypt(encrypted_msg)
    print(
        "[DH] Successfully Encrypted/Decrypted with Derived Key:",
        MESSAGE == decrypted_msg,
    )
