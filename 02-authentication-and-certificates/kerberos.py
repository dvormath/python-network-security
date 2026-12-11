import getpass
import json
import pickle
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

REALM_NAME = "@KERBEROS"

AS_TGS_SHARED_KEY = get_random_bytes(32)
TGS_FS_SHARED_KEY = get_random_bytes(32)


def derive_secret_key(username: str, password: str) -> bytes:
    """
    Derives the given user's secret key from the username and password.
    This one-way derivation function uses SHA256 as the hashing algorithm.
    The salt (combined username and realm name) is prepended to the given
    password so that two different encryption keys are generated for users
    with the same password.
    """
    unique_login = (username + REALM_NAME + password).encode()

    h = SHA256.new()
    h.update(unique_login)
    secret_key = h.digest()

    return secret_key


def encrypt(key: bytes, data: Any) -> bytes:
    """Encrypts the given data using AES."""
    cipher = AES.new(key, AES.MODE_EAX)
    serialized_data = pickle.dumps(data)
    ct, tag = cipher.encrypt_and_digest(serialized_data)
    nonce = cipher.nonce
    
    return nonce + tag + ct


def decrypt(key: bytes, data: bytes) -> Any:
    """Decrypts the given message using AES."""
    nonce = data[:16]
    tag = data[16:32]
    ct = data[32:]

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

    try:
        pt = cipher.decrypt_and_verify(ct, tag)
        return pickle.loads(pt)
    except ValueError:
        return None

class AuthenticationServer:
    """The authentication server in Kerberos."""

    def __init__(self) -> None:
        with open("users.json", "rb") as file:
            self.users = {k: bytes.fromhex(v) for k, v in json.load(file).items()}

    def request_authentication(self, username: str) -> Optional[Tuple[bytes, bytes]]:
        """Requests authentication for the given user from the authentication server."""
        # Message 1: client/TGS session key encrypted using client secret key
        client_secret_key = self.users.get(username)
        if client_secret_key is None:
            return None
        
        client_tgs_session_key = get_random_bytes(32)
        client_tgs_session_key_encrypted = encrypt(client_secret_key, client_tgs_session_key)

        # Message 2: TGT encrypted using shared key between AS and TGS
        tgt = Ticket(username=username, session_key=client_tgs_session_key)
        tgt_encrypted = encrypt(AS_TGS_SHARED_KEY, tgt)
        
        return client_tgs_session_key_encrypted, tgt_encrypted


class TicketGrantingServer:
    """The ticket-granting server in Kerberos."""

    def request_authorization(
        self,
        tgt_encrypted: bytes,
        authenticator_encrypted: bytes,
    ) -> Optional[Tuple[bytes, bytes]]:
        """Requests service authorization from the ticket-granting server by using the given TGT and authenticator."""

        # Message 5: client/FS session key encrypted using client/TGS session key
        # Decrypt the tgt using the AS_TGS_SHARED_KEY
        tgt = decrypt(AS_TGS_SHARED_KEY, tgt_encrypted)
        if tgt is None:
            return None
        # Use the decrypted tgt to return the client_tgs_session_key
        client_tgs_session_key = tgt.session_key

        # Decrypt the authenticator using the acquired client_tgs_session key to retrieve the identity of the client.
        authenticator = decrypt(client_tgs_session_key, authenticator_encrypted)
        if authenticator is None:
            return None
        
        # Compare the identity from the tgt and the authenticator to determine if they are the same. 
        if authenticator.username != tgt.username:
            return None
        
        # Create the client/FS session key and encrypt it using the client/TGS session key.
        client_fs_session_key = get_random_bytes(32)
        client_fs_session_key_encrypted = encrypt(client_tgs_session_key, client_fs_session_key)

        # Message 6: service ticket encrypted using shared key between TGS and FS
        service_ticket = Ticket(username=tgt.username, session_key=client_fs_session_key)
        service_ticket_encrypted = encrypt(TGS_FS_SHARED_KEY, service_ticket)

        return client_fs_session_key_encrypted, service_ticket_encrypted


class FileServer:
    """The file server in Kerberos."""

    def request_file(
        self,
        filename: str,
        ticket_encrypted: bytes,
        authenticator_encrypted: bytes,
    ) -> Optional[bytes]:
        """Requests the given file from the file server by using the given service ticket and authenticator as authorization."""
        service_ticket = decrypt(TGS_FS_SHARED_KEY, ticket_encrypted)
        if service_ticket is None:
            return None
        
        client_fs_session_key = service_ticket.session_key

        authenticator = decrypt(client_fs_session_key, authenticator_encrypted)
        if authenticator is None:
            return None
        
        if authenticator.username != service_ticket.username:
            return None
        
        with open(filename, "r") as file:
            file_contents = file.read()

        # Message 9: the file request response encrypted using the client/FS session key
        response = FileResponse(data=file_contents, timestamp=authenticator.timestamp)
        response_encrypted = encrypt(client_fs_session_key, response)
        
        return response_encrypted


class Client:
    """The client in Kerberos."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.secret_key = derive_secret_key(username, password)

    @classmethod
    def from_terminal(cls):
        """Creates a client object using user input from the terminal."""

        username = input("Username: ")
        password = getpass.getpass("Password: ")
        return cls(username, password)

    def get_file(self, filename: str):
        """Gets the given file from the file server."""
        AS = AuthenticationServer()
        TGS = TicketGrantingServer()
        FS = FileServer()

        ##############################################################################################################
        # AUTHENTICATION Server
        ##############################################################################################################
        AS_result = AS.request_authentication(self.username)
        if AS_result is None:
            print("Incorrect username.")
            return None

        # Acquire the client/TGS session key and the encrypted TGT from the AS.
        # Decrypt the client/TGS session key but don't tough the encrypted TGT. Send both to the TGS.
        client_tgs_session_key_encrypted, tgt_encrypted = AS_result
        client_tgs_session_key = decrypt(self.secret_key, client_tgs_session_key_encrypted)
        if client_tgs_session_key is None:
            print("Failed to decrypt client/TGS session key.")
            return None

        # Message 3: client forwards message 2 (TGT) from AS to TGS
        # Message 4: authenticator encrypted using client/TGS session key
        tgs_authenticator_encrypted = encrypt(client_tgs_session_key, Authenticator(username=self.username))
        ##############################################################################################################
        # TGS server
        ##############################################################################################################
        TGS_Result = TGS.request_authorization(tgt_encrypted, tgs_authenticator_encrypted)
        if TGS_Result is None:
            print("Request authorization for Ticket Granting Server failed.")
            return None
        
        client_fs_session_key_encrypted, service_ticket_encrypted = TGS_Result
        client_fs_session_key = decrypt(client_tgs_session_key, client_fs_session_key_encrypted)
        if client_fs_session_key is None:
            print("Failed to decrypt client/FS session key.")
            return None
        ##############################################################################################################
        # FS server
        ##############################################################################################################
        # Message 7: client forwards message 6 (service ticket) from TGS to FS
        # Message 8: authenticator encrypted using client/FS session key
        fs_authenticator_encrypted = encrypt(client_fs_session_key, Authenticator(username=self.username))
        response_encrypted = FS.request_file(filename, service_ticket_encrypted, fs_authenticator_encrypted)
        if response_encrypted is None:
            print("Failed request authorization for File Server.")

        response = decrypt(client_fs_session_key, response_encrypted)
        if response is None:
            print("Failed decrypt response from File Server.")
        
        print(f"Retrieved {filename} from FS:")
        print(response.data)
        return response


@dataclass(frozen=True)
class Ticket:
    """A ticket that acts as both a ticket-granting ticket (TGT) and a service ticket."""

    username: str
    session_key: bytes
    validity: float = field(init=False, default_factory=lambda: time.time() + 3600)


@dataclass(frozen=True)
class Authenticator:
    """An authenticator used by the client to confirm their identity with the various servers."""

    username: str
    timestamp: float = field(init=False, default_factory=time.time)


@dataclass(frozen=True)
class FileResponse:
    """A response to a file request that contains the file's data and a timestamp to confirm the file server's identity."""

    data: str
    timestamp: float


if __name__ == "__main__":
    client = Client.from_terminal()
    client.get_file("test.txt")
