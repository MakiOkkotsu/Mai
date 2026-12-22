# Stores MAI's secrets (database key, NVD API key) in Windows Credential Manager.

import sys


SERVICE_NAME = "MAI Vulnerability Scanner"
DATABASE_KEY_NAME = "database-encryption-key"
NVD_API_KEY_NAME = "nvd-api-key"


class SecureStorageError(RuntimeError):
    pass


# Windows only on purpose: there is no fallback to a plaintext keyring.
def _get_backend():
    if sys.platform != "win32":
        raise SecureStorageError("MAI's secure credential storage requires Windows.")

    try:
        from keyring.backends.Windows import WinVaultKeyring

        return WinVaultKeyring()
    except (ImportError, RuntimeError) as exc:
        raise SecureStorageError(
            "Windows Credential Manager is unavailable. MAI cannot safely open its database."
        ) from exc


def get_secret(name: str) -> str | None:
    try:
        return _get_backend().get_password(SERVICE_NAME, name)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not read a MAI secret."
        ) from exc


def set_secret(name: str, value: str) -> None:
    try:
        _get_backend().set_password(SERVICE_NAME, name, value)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not save a MAI secret."
        ) from exc


def delete_secret(name: str) -> None:
    backend = _get_backend()
    try:
        if backend.get_password(SERVICE_NAME, name) is not None:
            backend.delete_password(SERVICE_NAME, name)
    except SecureStorageError:
        raise
    except Exception as exc:
        raise SecureStorageError(
            "Windows Credential Manager could not delete a MAI secret."
        ) from exc
