"""Keeps MAI's two secrets in Windows Credential Manager instead of in a file.

Note to self: MAI has two secrets.
  1. The database encryption key (a random 64-character code made on first launch).
  2. The user's optional NVD API key.
Windows Credential Manager is the built-in Windows "password vault". Things stored there are
locked to the signed-in Windows account, which is much safer than writing them in a file.
The `keyring` library is what lets Python talk to that vault.
"""

import sys


# These names are the labels the secrets are filed under in Credential Manager.
# If I rename any of them, existing users would "lose" their saved key, so leave them alone.
SERVICE_NAME = "MAI Vulnerability Scanner"
DATABASE_KEY_NAME = "database-encryption-key"
NVD_API_KEY_NAME = "nvd-api-key"


class SecureStorageError(RuntimeError):
    """Raised when MAI cannot use Windows Credential Manager.

    Having one error type means the rest of the app only needs to catch this one.
    """


def _get_backend():
    # Credential Manager only exists on Windows, so stop early anywhere else.
    if sys.platform != "win32":
        raise SecureStorageError("MAI's secure credential storage requires Windows.")

    # I import the Windows backend directly (instead of letting keyring guess) so MAI can
    # never silently fall back to a weaker storage method.
    try:
        from keyring.backends.Windows import WinVaultKeyring

        return WinVaultKeyring()
    except (ImportError, RuntimeError) as exc:
        raise SecureStorageError(
            "Windows Credential Manager is unavailable. MAI cannot safely open its database."
        ) from exc


# The three functions below all follow the same pattern:
#   - do the job with Credential Manager
#   - if our own SecureStorageError happens, pass it on unchanged
#   - turn any other surprise error into a SecureStorageError with a friendly message
#     (`from exc` keeps the original error attached, which helps when debugging)

def get_secret(name: str) -> str | None:
    """Return the saved secret, or None if nothing is saved under that name yet."""
    try:
        return _get_backend().get_password(SERVICE_NAME, name)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not read a MAI secret."
        ) from exc


def set_secret(name: str, value: str) -> None:
    """Save (or replace) a secret."""
    try:
        _get_backend().set_password(SERVICE_NAME, name, value)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not save a MAI secret."
        ) from exc


def delete_secret(name: str) -> None:
    """Delete a secret. Doing nothing is fine if it was never saved."""
    backend = _get_backend()
    try:
        # Only delete if it exists; deleting a missing entry would raise an error.
        if backend.get_password(SERVICE_NAME, name) is not None:
            backend.delete_password(SERVICE_NAME, name)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not delete a MAI secret."
        ) from exc
