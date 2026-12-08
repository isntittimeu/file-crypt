#!/usr/bin/env python3
"""
file_crypt.py - password-based file/folder encryption (AES-256-GCM + scrypt)

Usage:
    python file_crypt.py encrypt <file-or-folder> [-o OUTPUT] [--force]
                                 [--delete-original [--yes]]
    python file_crypt.py decrypt <file.enc>       [-o OUTPUT] [--force]
    python file_crypt.py selftest

- Files are encrypted to <name>.enc
- Folders are zipped in memory first, then encrypted to <foldername>.enc
- Password is asked for at the prompt (never on the command line)
- AES-GCM is authenticated: a wrong password or tampered file fails cleanly

selftest
    Checks this PC is set up correctly, without touching any of your files.
    Works in a temporary folder that is removed afterwards. Includes a
    known-answer test: a fixed sample encrypted by this script version must
    decrypt correctly, which proves a .enc made on another PC will open here.

--delete-original
    After encrypting, the .enc file is read back from disk and decrypted to
    prove it matches the original. Only if that check passes is the original
    overwritten with random data and deleted. You are asked to type YES first
    unless --yes is given.

    Note: overwriting is best-effort. On SSDs, OneDrive/synced folders, and
    drives with shadow copies/backups, old copies may still exist elsewhere.
    BitLocker full-disk encryption is the real protection for those cases.

Requires:  pip install cryptography

WARNING: if you lose the password the data cannot be recovered.
"""

import argparse
import getpass
import io
import os
import platform
import shutil
import stat
import sys
import tempfile
import time
import zipfile

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.exceptions import InvalidTag
except ImportError:
    sys.exit("Missing library. Run:  pip install cryptography")

FORMAT_VERSION = "FCR1"
MAGIC = b"FCR1"
KIND_FILE = 0
KIND_FOLDER = 1
SALT_LEN = 16
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN
WIPE_CHUNK = 1024 * 1024

# scrypt cost: 2**17 = ~128 MB RAM, ~0.5-1 s per key. Deliberately slow
# to make password guessing expensive.
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1

# Known-answer sample for selftest (password "file_crypt selftest").
KAT_PASSWORD = "file_crypt selftest"
KAT_NAME = "selftest.txt"
KAT_DATA = b"file_crypt known-answer test v1\n"
KAT_BLOB_HEX = (
    "4643523100000102030405060708090a0b0c0d0e0f6465666768696a6b6c6d6e6f"
    "41d15b64208f86a3c0c11c4e7b625abb6a54b97c9911e76c39545820c1a406be"
    "2ed0c27dc3f86668365a7165b31b3c0327d6a8d09bdb5468beccf24a95df"
)


class DecryptError(Exception):
    pass


def derive_key(password, salt):
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def ask_password(confirm):
    pw = getpass.getpass("Password=[REDACTED_PASSWORD]
    if not pw:
        sys.exit("Empty password - aborted.")
    if confirm:
        if len(pw) < 12:
            print("Note: a passphrase of 12+ characters is strongly recommended.")
        if getpass.getpass("Confirm password=[REDACTED_PASSWORD] != pw:
            sys.exit("Passwords do not match - aborted.")
    return pw


# ---------------------------------------------------------------- core format

def build_blob(password, kind, name, data):
    """Return (blob, key, payload) for the given content."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    header = MAGIC + bytes([kind]) + salt + nonce
    name_b = name.encode("utf-8")
    payload = len(name_b).to_bytes(2, "big") + name_b + data
    # Header is passed as associated data, so it is tamper-protected too.
    blob = header + AESGCM(key).encrypt(nonce, payload, header)
    return blob, key, payload


def open_blob(password, blob):
    """Return (kind, name, data). Raises DecryptError on any failure."""
    if len(blob) < HEADER_LEN or not blob.startswith(MAGIC):
        raise DecryptError("Not a file_crypt file.")
    header = blob[:HEADER_LEN]
    kind = header[len(MAGIC)]
    salt = header[len(MAGIC) + 1:len(MAGIC) + 1 + SALT_LEN]
    nonce = header[-NONCE_LEN:]
    key = derive_key(password, salt)
    try:
        payload = AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag:
        raise DecryptError("Wrong password, or the file has been modified/corrupted.")
    name_len = int.from_bytes(payload[:2], "big")
    name = payload[2:2 + name_len].decode("utf-8")
    return kind, name, payload[2 + name_len:]


# ---------------------------------------------------------------- folders

def zip_folder(folder):
    buf = io.BytesIO()
    base = os.path.abspath(folder)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(base):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.relpath(full, base))
    return buf.getvalue()


def safe_unzip(data, dest):
    dest = os.path.abspath(dest)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for member in zf.namelist():
            target = os.path.abspath(os.path.join(dest, member))
            if not target.startswith(dest + os.sep) and target != dest:
                sys.exit("Unsafe path in archive: " + member)
        zf.extractall(dest)


def check_output(path, force):
    if os.path.exists(path) and not force:
        sys.exit("Output already exists: " + path + "  (use --force to overwrite)")


# ---------------------------------------------------------------- deletion

def wipe_file(path):
    """Overwrite a file with random bytes, flush to disk, then delete it."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)  # clear read-only flag
    size = os.path.getsize(path)
    with open(path, "r+b") as fh:
        remaining = size
        while remaining > 0:
            n = min(WIPE_CHUNK, remaining)
            fh.write(os.urandom(n))
            remaining -= n
        fh.flush()
        os.fsync(fh.fileno())
    # Rename before removing so the original filename doesn't linger
    # in the directory entry.
    scrubbed = os.path.join(os.path.dirname(path), os.urandom(8).hex() + ".tmp")
    os.replace(path, scrubbed)
    os.remove(scrubbed)


def wipe_path(path):
    """Wipe a single file, or every file in a folder, then remove the folder."""
    if os.path.isfile(path):
        wipe_file(path)
        return 1
    count = 0
    for root, dirs, files in os.walk(path, topdown=False):
        for f in files:
            wipe_file(os.path.join(root, f))
            count += 1
        for d in dirs:
            os.rmdir(os.path.join(root, d))
    os.rmdir(path)
    return count


def confirm_delete(src, assume_yes):
    if assume_yes:
        return True
    kind = "folder and EVERYTHING in it" if os.path.isdir(src) else "file"
    print("")
    print("About to permanently delete the original " + kind + ":")
    print("  " + src)
    answer = input("Type YES to confirm: ").strip()
    return answer == "YES"


def verify_on_disk(out, key, expected_payload):
    """Read the .enc back from disk and check it decrypts to the original."""
    with open(out, "rb") as fh:
        blob = fh.read()
    header = blob[:HEADER_LEN]
    nonce = header[-NONCE_LEN:]
    try:
        payload = AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag:
        return False
    return payload == expected_payload


# ---------------------------------------------------------------- main ops

def encrypt(src, out, force, delete_original, assume_yes):
    src = os.path.abspath(src.rstrip("\\/"))
    if os.path.isdir(src):
        kind, data = KIND_FOLDER, zip_folder(src)
    elif os.path.isfile(src):
        kind = KIND_FILE
        with open(src, "rb") as fh:
            data = fh.read()
    else:
        sys.exit("Not found: " + src)

    out = os.path.abspath(out or src + ".enc")
    check_output(out, force)

    if delete_original and kind == KIND_FOLDER:
        if out.startswith(src + os.sep):
            sys.exit("Output is inside the folder being deleted - choose another -o path.")

    password=[REDACTED_PASSWORD]
    blob, key, payload = build_blob(password, kind, os.path.basename(src), data)

    with open(out, "wb") as fh:
        fh.write(blob)
        fh.flush()
        os.fsync(fh.fileno())
    print("Encrypted -> " + out)

    if not delete_original:
        print("The original is untouched. Test decrypting before you delete it.")
        return

    print("Verifying the encrypted file on disk...")
    if not verify_on_disk(out, key, payload):
        sys.exit("Verification FAILED - original has NOT been deleted.")
    print("Verified OK.")

    if not confirm_delete(src, assume_yes):
        print("Not confirmed - original kept.")
        return

    try:
        count = wipe_path(src)
    except OSError as e:
        sys.exit("Delete stopped part-way: " + str(e) +
                 "\nThe .enc file is complete and verified; remove the rest manually.")
    print("Original overwritten and deleted (" + str(count) + " file(s)).")
    print("Keep your password safe - the .enc file is now the only copy.")


def decrypt(src, out, force):
    with open(src, "rb") as fh:
        blob = fh.read()
    if len(blob) < HEADER_LEN or not blob.startswith(MAGIC):
        sys.exit("Not a file_crypt file: " + src)

    password=[REDACTED_PASSWORD]
    try:
        kind, name, data = open_blob(password, blob)
    except DecryptError as e:
        sys.exit(str(e))

    folder = os.path.dirname(os.path.abspath(src))
    out = out or os.path.join(folder, name)
    check_output(out, force)

    if kind == KIND_FOLDER:
        os.makedirs(out, exist_ok=True)
        safe_unzip(data, out)
    else:
        with open(out, "wb") as fh:
            fh.write(data)
    print("Decrypted -> " + out)


# ---------------------------------------------------------------- selftest

def selftest():
    print("file_crypt self-test  (format " + FORMAT_VERSION + ")")
    print("Python " + platform.python_version() + " on " + platform.system() + " " + platform.release())
    print("Your own files are not touched. This takes a few seconds.")
    print("")

    results = []

    def check(label, fn):
        t0 = time.time()
        try:
            fn()
            ok, detail = True, ""
        except Exception as e:  # report every failure, keep going
            ok, detail = False, str(e) or e.__class__.__name__
        took = time.time() - t0
        mark = "PASS" if ok else "FAIL"
        line = "  [" + mark + "] " + label + "  (" + format(took, ".1f") + "s)"
        if detail:
            line += "\n         -> " + detail
        print(line)
        results.append(ok)

    work = tempfile.mkdtemp(prefix="file_crypt_selftest_")
    pw = "selftest-" + os.urandom(6).hex()

    def t_known_answer():
        kind, name, data = open_blob(KAT_PASSWORD, bytes.fromhex(KAT_BLOB_HEX))
        if kind != KIND_FILE or name != KAT_NAME or data != KAT_DATA:
            raise AssertionError("Sample decrypted to unexpected content")

    def t_file_roundtrip():
        data = os.urandom(200000) + "£ ünïcode ✓".encode("utf-8")
        src = os.path.join(work, "sample.bin")
        with open(src, "wb") as fh:
            fh.write(data)
        blob, _k, _p = build_blob(pw, KIND_FILE, "sample.bin", data)
        enc = src + ".enc"
        with open(enc, "wb") as fh:
            fh.write(blob)
        with open(enc, "rb") as fh:
            kind, name, back = open_blob(pw, fh.read())
        if kind != KIND_FILE or name != "sample.bin" or back != data:
            raise AssertionError("Decrypted file does not match the original")

    def t_folder_roundtrip():
        src = os.path.join(work, "folder")
        os.makedirs(os.path.join(src, "sub", "deeper"))
        files = {
            "a.txt": b"top level",
            os.path.join("sub", "b.csv"): b"x,y\n1,2\n",
            os.path.join("sub", "deeper", "c.bin"): os.urandom(5000),
        }
        for rel, content in files.items():
            with open(os.path.join(src, rel), "wb") as fh:
                fh.write(content)
        blob, _k, _p = build_blob(pw, KIND_FOLDER, "folder", zip_folder(src))
        kind, _name, data = open_blob(pw, blob)
        dest = os.path.join(work, "restored")
        os.makedirs(dest)
        safe_unzip(data, dest)
        for rel, content in files.items():
            with open(os.path.join(dest, rel), "rb") as fh:
                if fh.read() != content:
                    raise AssertionError("Restored folder differs at " + rel)

    def t_wrong_password():
        blob, _k, _p = build_blob(pw, KIND_FILE, "x.txt", b"secret")
        try:
            open_blob(pw + "-wrong", blob)
        except DecryptError:
            return
        raise AssertionError("Wrong password was accepted")

    def t_tamper():
        blob, _k, _p = build_blob(pw, KIND_FILE, "x.txt", b"secret data")
        bad = bytearray(blob)
        bad[-5] ^= 0x01  # flip one bit in the ciphertext
        try:
            open_blob(pw, bytes(bad))
        except DecryptError:
            return
        raise AssertionError("Modified file was accepted")

    def t_wipe():
        victim = os.path.join(work, "wipe_me.txt")
        with open(victim, "wb") as fh:
            fh.write(b"delete me" * 1000)
        wipe_file(victim)
        if os.path.exists(victim):
            raise AssertionError("File still exists after wipe")

    try:
        check("Known-answer sample decrypts (cross-PC compatibility)", t_known_answer)
        check("File encrypt -> decrypt round trip", t_file_roundtrip)
        check("Folder encrypt -> decrypt round trip", t_folder_roundtrip)
        check("Wrong password is rejected", t_wrong_password)
        check("Tampered file is rejected", t_tamper)
        check("Secure delete removes a file", t_wipe)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print("")
    passed = sum(results)
    if passed == len(results):
        print("ALL " + str(passed) + " CHECKS PASSED - this PC is ready to use file_crypt.")
        return 0
    print(str(len(results) - passed) + " of " + str(len(results)) +
          " checks FAILED - do not rely on file_crypt on this PC until fixed.")
    return 1


def main():
    p = argparse.ArgumentParser(description="Encrypt/decrypt files or folders with a password.")
    p.add_argument("mode", choices=["encrypt", "decrypt", "selftest"])
    p.add_argument("path", nargs="?",
                   help="file or folder to encrypt, or .enc file to decrypt")
    p.add_argument("-o", "--output", help="output path (default: alongside the input)")
    p.add_argument("--force", action="store_true", help="overwrite output if it exists")
    p.add_argument("--delete-original", action="store_true",
                   help="after a verified encrypt, overwrite and delete the original")
    p.add_argument("--yes", action="store_true",
                   help="skip the YES confirmation for --delete-original")
    a = p.parse_args()

    if a.mode == "selftest":
        sys.exit(selftest())
    if not a.path:
        p.error("a path is required for " + a.mode)
    if a.mode == "encrypt":
        encrypt(a.path, a.output, a.force, a.delete_original, a.yes)
    else:
        if a.delete_original:
            sys.exit("--delete-original only applies to encrypt.")
        decrypt(a.path, a.output, a.force)


if __name__ == "__main__":
    main()
