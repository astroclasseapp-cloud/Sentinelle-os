"""Per-user Windows quarantine protected with the operating system's DPAPI."""

from __future__ import annotations

import ctypes
import hashlib
import os
import sqlite3
import stat
import struct
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from ctypes import wintypes

from scan_cache import default_data_directory


_MAGIC = b"SNTQ1\r\n"
_CHUNK_SIZE = 64 * 1024
_MAX_ENCRYPTED_CHUNK = _CHUNK_SIZE + 4096
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


@dataclass(frozen=True)
class QuarantineEntry:
    identifier: str
    original_path: str
    sha256: str
    size: int
    created_at: str
    status: str
    restored_path: str | None


def _local_key() -> bytes:
    """Clé locale (0600) pour la quarantaine hors Windows : rend la copie inexécutable et illisible
    pour d'autres analyseurs ; ce n'est PAS un chiffrement contre quelqu'un qui a accès à ton compte."""
    path = default_data_directory() / "Quarantine" / "local.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        key = path.read_bytes()
        if len(key) == 32:
            return key
    except OSError:
        pass
    key = os.urandom(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(key)
    return key


def _xor(left: bytes, right: bytes) -> bytes:
    size = len(left)
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).to_bytes(size, "big")


def _local_transform(data: bytes, decrypt: bool) -> bytes:
    """Flux SHAKE-256 XOR (symétrique), nonce aléatoire en tête, étiquette d'intégrité en queue."""
    key = _local_key()
    if decrypt:
        if len(data) < 16 + 8:
            raise ValueError("bloc de quarantaine invalide")
        nonce, body = data[:16], data[16:]
        stream = hashlib.shake_256(key + nonce).digest(len(body))
        clear = _xor(body, stream)
        payload, tag = clear[:-8], clear[-8:]
        if tag != hashlib.sha256(key + nonce + payload).digest()[:8]:
            raise ValueError("bloc de quarantaine altéré")
        return payload
    nonce = os.urandom(16)
    framed = data + hashlib.sha256(key + nonce + data).digest()[:8]
    stream = hashlib.shake_256(key + nonce).digest(len(framed))
    return nonce + _xor(framed, stream)


def _dpapi_transform(data: bytes, decrypt: bool) -> bytes:
    if os.name != "nt":
        return _local_transform(data, decrypt)

    crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    protect = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    protect.argtypes = (
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    )
    protect.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel32.LocalFree.restype = ctypes.c_void_p

    input_buffer = ctypes.create_string_buffer(data, len(data))
    input_blob = _DataBlob(
        len(data), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_ubyte))
    )
    output_blob = _DataBlob()
    description = wintypes.LPWSTR()
    if decrypt:
        success = protect(
            ctypes.byref(input_blob),
            ctypes.byref(description),
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
    else:
        success = protect(
            ctypes.byref(input_blob),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
    if not success:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))
        if decrypt and description:
            kernel32.LocalFree(ctypes.cast(description, ctypes.c_void_p))


def _read_exact(file, length: int) -> bytes:
    parts: list[bytes] = []
    remaining = length
    while remaining:
        chunk = file.read(remaining)
        if not chunk:
            raise ValueError("Le fichier de quarantaine est tronqué.")
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _version(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (
        metadata.st_size,
        getattr(metadata, "st_mtime_ns", int(metadata.st_mtime * 1_000_000_000)),
        getattr(metadata, "st_dev", 0),
        getattr(metadata, "st_ino", 0),
    )


class QuarantineStore:
    def __init__(self, directory: str | os.PathLike[str] | None = None) -> None:
        self.directory = (
            Path(directory)
            if directory is not None
            else default_data_directory() / "Quarantine"
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        self.database_path = self.directory / "quarantine.sqlite3"
        with closing(sqlite3.connect(self.database_path, timeout=10)) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantined_files (
                    identifier TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    blob_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    restored_path TEXT
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database_path, timeout=10)

    def _blob_path(self, identifier: str, stored_name: str) -> Path:
        if (
            len(identifier) != 32
            or any(character not in "0123456789abcdef" for character in identifier)
            or stored_name != identifier + ".sntq"
        ):
            raise ValueError("Référence de fichier de quarantaine invalide.")
        return self.directory / stored_name

    @staticmethod
    def _verify_blob(
        blob_path: Path, expected_hash: str, expected_size: int
    ) -> None:
        digest = hashlib.sha256()
        total_size = 0
        with blob_path.open("rb") as file:
            if _read_exact(file, len(_MAGIC)) != _MAGIC:
                raise ValueError("La copie chiffrée a un format invalide.")
            index = 0
            while True:
                length = struct.unpack(">I", _read_exact(file, 4))[0]
                if length == 0:
                    break
                if length < 8 or length > _MAX_ENCRYPTED_CHUNK:
                    raise ValueError("La copie chiffrée contient un bloc invalide.")
                cleartext = _dpapi_transform(
                    _read_exact(file, length), decrypt=True
                )
                if len(cleartext) < 8 or struct.unpack(">Q", cleartext[:8])[0] != index:
                    raise ValueError("L'ordre des blocs chiffrés est invalide.")
                content = cleartext[8:]
                digest.update(content)
                total_size += len(content)
                index += 1
            if file.read(1):
                raise ValueError("La copie chiffrée contient des données supplémentaires.")
        if total_size != expected_size or digest.hexdigest() != expected_hash:
            raise ValueError("La copie chiffrée n'a pas passé la vérification d'intégrité.")

    def quarantine_file(
        self,
        path: str | os.PathLike[str],
        expected_sha256: str | None = None,
    ) -> tuple[QuarantineEntry, bool, str | None]:
        if expected_sha256 is not None and (
            len(expected_sha256) != 64
            or any(character not in "0123456789abcdefABCDEF" for character in expected_sha256)
        ):
            raise ValueError("L'empreinte attendue doit être un SHA-256 valide.")
        raw_path = Path(path).expanduser()
        if raw_path.is_symlink():
            raise ValueError("Les liens symboliques ne peuvent pas être mis en quarantaine.")
        source = raw_path.resolve(strict=True)
        initial = os.stat(source, follow_symlinks=False)
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError("Seuls les fichiers ordinaires peuvent être mis en quarantaine.")
        initial_version = _version(initial)

        identifier = uuid.uuid4().hex
        blob_name = identifier + ".sntq"
        blob_path = self.directory / blob_name
        temporary_path = self.directory / (identifier + ".tmp")
        digest = hashlib.sha256()
        total_size = 0
        try:
            with source.open("rb") as input_file, temporary_path.open("xb") as output_file:
                opened_version = _version(os.fstat(input_file.fileno()))
                if opened_version != initial_version:
                    raise OSError("Le fichier a changé avant sa mise en quarantaine.")
                output_file.write(_MAGIC)
                index = 0
                while True:
                    chunk = input_file.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    total_size += len(chunk)
                    encrypted = _dpapi_transform(
                        struct.pack(">Q", index) + chunk, decrypt=False
                    )
                    output_file.write(struct.pack(">I", len(encrypted)))
                    output_file.write(encrypted)
                    index += 1
                output_file.write(struct.pack(">I", 0))
                output_file.flush()
                os.fsync(output_file.fileno())
                if _version(os.fstat(input_file.fileno())) != initial_version:
                    raise OSError("Le fichier a été modifié pendant sa mise en quarantaine.")

            if _version(os.stat(source, follow_symlinks=False)) != initial_version:
                raise OSError("Le fichier source a changé; l'original a été conservé.")
            if total_size != initial_version[0]:
                raise OSError("La copie chiffrée est incomplète; l'original a été conservé.")
            if (
                expected_sha256 is not None
                and digest.hexdigest().casefold() != expected_sha256.casefold()
            ):
                raise OSError(
                    "Le fichier a changé depuis l'analyse; l'original a été conservé."
                )
            os.replace(temporary_path, blob_path)
            self._verify_blob(blob_path, digest.hexdigest(), total_size)
            created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            with closing(self._connect()) as connection:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO quarantined_files
                            (identifier, original_path, sha256, size, created_at,
                             blob_name, status, restored_path)
                        VALUES (?, ?, ?, ?, ?, ?, 'quarantined', NULL)
                        """,
                        (
                            identifier,
                            str(source),
                            digest.hexdigest(),
                            total_size,
                            created_at,
                            blob_name,
                        ),
                    )
        except BaseException:
            temporary_path.unlink(missing_ok=True)
            blob_path.unlink(missing_ok=True)
            raise

        entry = QuarantineEntry(
            identifier,
            str(source),
            digest.hexdigest(),
            total_size,
            created_at,
            "quarantined",
            None,
        )
        try:
            if _version(os.stat(source, follow_symlinks=False)) != initial_version:
                return entry, False, "Le fichier source a changé; l'original a été conservé."
            source.unlink()
        except OSError as error:
            return entry, False, str(error)
        return entry, True, None

    def entries(self) -> tuple[QuarantineEntry, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT identifier, original_path, sha256, size, created_at,
                       status, restored_path
                FROM quarantined_files
                WHERE status IN ('quarantined', 'restored')
                ORDER BY created_at DESC
                """
            ).fetchall()
        return tuple(QuarantineEntry(*row) for row in rows)

    def restore(
        self, identifier: str, destination: str | os.PathLike[str]
    ) -> Path:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT original_path, sha256, size, blob_name
                FROM quarantined_files
                WHERE identifier = ? AND status IN ('quarantined', 'restored')
                """,
                (identifier,),
            ).fetchone()
        if row is None:
            raise ValueError("L'élément de quarantaine n'existe plus.")
        _original_path, expected_hash, expected_size, blob_name = row
        requested = Path(destination).expanduser()
        if not requested.name or not requested.parent.is_dir():
            raise ValueError("Le dossier de restauration n'existe pas.")
        final_path = requested.parent.resolve() / requested.name
        if final_path.exists():
            raise FileExistsError(f"Le fichier existe déjà : {final_path}")

        blob_path = self._blob_path(identifier, blob_name)
        temporary_path = final_path.parent / (
            "." + final_path.name + "." + uuid.uuid4().hex + ".restore"
        )
        digest = hashlib.sha256()
        total_size = 0
        try:
            with blob_path.open("rb") as input_file, temporary_path.open("xb") as output_file:
                if _read_exact(input_file, len(_MAGIC)) != _MAGIC:
                    raise ValueError("Format de quarantaine invalide.")
                index = 0
                while True:
                    length = struct.unpack(">I", _read_exact(input_file, 4))[0]
                    if length == 0:
                        break
                    if length < 8 or length > _MAX_ENCRYPTED_CHUNK:
                        raise ValueError("Bloc chiffré de taille invalide.")
                    cleartext = _dpapi_transform(
                        _read_exact(input_file, length), decrypt=True
                    )
                    if len(cleartext) < 8:
                        raise ValueError("Bloc déchiffré invalide.")
                    stored_index = struct.unpack(">Q", cleartext[:8])[0]
                    if stored_index != index:
                        raise ValueError("Ordre des blocs de quarantaine invalide.")
                    content = cleartext[8:]
                    digest.update(content)
                    total_size += len(content)
                    output_file.write(content)
                    index += 1
                if input_file.read(1):
                    raise ValueError("Données supplémentaires dans le fichier de quarantaine.")
                output_file.flush()
                os.fsync(output_file.fileno())

            if total_size != expected_size or digest.hexdigest() != expected_hash:
                raise ValueError("L'intégrité du fichier restauré n'a pas pu être vérifiée.")
            os.rename(temporary_path, final_path)
            with closing(self._connect()) as connection:
                with connection:
                    connection.execute(
                        """
                        UPDATE quarantined_files
                        SET status = 'restored', restored_path = ?
                        WHERE identifier = ?
                        """,
                        (str(final_path), identifier),
                    )
            return final_path
        except BaseException:
            temporary_path.unlink(missing_ok=True)
            raise

    def delete(self, identifier: str) -> None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT blob_name FROM quarantined_files
                WHERE identifier = ? AND status IN ('quarantined', 'restored')
                """,
                (identifier,),
            ).fetchone()
        if row is None:
            raise ValueError("L'élément de quarantaine n'existe plus.")
        blob_path = self._blob_path(identifier, row[0])
        blob_path.unlink()
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    "DELETE FROM quarantined_files WHERE identifier = ?",
                    (identifier,),
                )
