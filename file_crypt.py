#!/usr/bin/env python3
"""
file_crypt.py - password-based file/folder encryption (AES-256-GCM + scrypt)
Version 1.1.0  (file format FCR1 - unchanged since 1.0)

Usage:
    python file_crypt.py encrypt <file-or-folder> [-o OUTPUT] [--force]
                                 [--delete-original [--yes]]
    python file_crypt.py decrypt <file.enc>       [-o OUTPUT] [--force]

    python file_crypt.py encrypt-batch <folder> [--hide-names [-o OUTFOLDER]]
                                       [--force] [--delete-original [--yes]]
    python file_crypt.py decrypt-batch <folder> [-o OUTFOLDER] [--force]

    python file_crypt.py selftest

encrypt / decrypt
    A file becomes <name>.enc. A folder is zipped in memory and becomes one
    <foldername>.enc.

encrypt-batch
    Encrypts every file in a folder (and its subfolders) separately, asking
    for the password once. By default each file gets a .enc next to it, so
    the folder layout stays the same and you can decrypt files one at a time.

    --hide-names: the .enc files are written flat into a separate folder
    (default <folder>_hidden) with random names like 3f9a1c0e7b2d4a6f.enc.
    The original name and subfolder path are stored INSIDE the encryption,
    so decrypt-batch puts everything back exactly where it was. File sizes
    and the number of files are still visible.

decrypt-batch
    Decrypts every .enc file under a folder, asking for the password once.
    Output goes to -o OUTFOLDER, or alongside the .enc files if not given.

--delete-original
    Each .enc is read back from disk and decrypted to prove it matches the
    original. Only then is the original overwritten with random data and
    deleted. You are asked to type YES first unless --yes is given.
    Overwriting is best-effort: on SSDs, OneDrive/synced folders and drives
    with backups/shadow copies, old copies may survive. BitLocker covers that.

selftest
    Checks this PC is set up correctly without touching your files.

Requires:  pip install cryptography
WARNING: if you lose the password the data cannot be recovered.
"""

import argparse
import getpass
import io
import os
import platform
import re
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

VERSION = "1.1.0"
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
KAT_PHRASE = "file_crypt selftest"
KAT_NAME = "selftest.txt"
KAT_DATA = b"file_crypt known-answer test v1\n"
KAT_BLOB_HEX = (
    "4643523100000102030405060708090a0b0c0d0e0f6465666768696a6b6c6d6e6f"
    "41d15b64208f86a3c0c11c4e7b625abb6a54b97c9911e76c39545820c1a406be"
    "2ed0c27dc3f86668365a7165b31b3c0327d6a8d09bdb5468beccf24a95df"
)
HIDDEN_NAME_RE = re.compile(r"^[0-9a-f]{16}\.enc$")


class DecryptError(Exception):
    pass


def derive_key(password, salt):
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def ask_password(confirm):
    pw = getpass.getpass("Passphrase > ")
    if not pw:
        sys.exit("Empty password - aborted.")
    if confirm:
        if len(pw) < 12:
            print("Note: a passphrase of 12+ characters is strongly recommended.")
        if getpass.getpass("Confirm passphrase > ") != pw:
            sys.exit("Passwords do not match - aborted.")
    return pw


def ask_yes(prompt_lines):
    print("")
    for line in prompt_lines:
        print(line)
    return input("Type YES to confirm: ").strip() == "YES"


# ---------------------------------------------------------------- core format

def seal(key, salt, kind, name, data):
    """Encrypt one item with an already-derived key. Returns (blob, payload)."""
    nonce = os.urandom(NONCE_LEN)
    header = MAGIC + bytes([kind]) + salt + nonce
    name_b = name.encode("utf-8")
    payload = len(name_b).to_bytes(2, "big") + name_b + data
    # Header is passed as associated data, so it is tamper-protected too.
    return header + AESGCM(key).encrypt(nonce, payload, header), payload


def build_blob(password, kind, name, data):
    """Return (blob, key, payload) using a fresh salt."""
    salt = os.urandom(SALT_LEN)
    key = derive_key(password, salt)
    blob, payload = seal(key, salt, kind, name, data)
    return blob, key, payload


def open_blob(password, blob, key_cache=None):
    """Return (kind, name, data). Raises DecryptError on any failure.

    key_cache (dict salt->key) lets a batch reuse the slow scrypt step for
    files that share a salt (all files from one encrypt-batch run do).
    """
    if len(blob) < HEADER_LEN or not blob.startswith(MAGIC):
        raise DecryptError("Not a file_crypt file.")
    header = blob[:HEADER_LEN]
    kind = header[len(MAGIC)]
    salt = header[len(MAGIC) + 1:len(MAGIC) + 1 + SALT_LEN]
    nonce = header[-NONCE_LEN:]
    if key_cache is not None and salt in key_cache:
        key = key_cache[salt]
    else:
        key = derive_key(password, salt)
        if key_cache is not None:
            key_cache[salt] = key
    try:
        payload = AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag:
        raise DecryptError("Wrong password, or the file has been modified/corrupted.")
    name_len = int.from_bytes(payload[:2], "big")
    name = payload[2:2 + name_len].decode("utf-8")
    return kind, name, payload[2 + name_len:]


def safe_parts(name):
    """Split a stored name ('a.txt' or 'sub/a.txt') into safe path parts."""
    parts = name.replace("\\", "/").split("/")
    if not parts or any(p in ("", ".", "..") or ":" in p for p in parts):
        return None
    return parts


def write_synced(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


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
                raise DecryptError("Unsafe path in archive: " + member)
        zf.extractall(dest)


def iter_files(base, only_enc=False, skip_enc=False):
    for root, dirs, files in os.walk(base):
        dirs.sort()
        for f in sorted(files):
            is_enc = f.lower().endswith(".enc")
            if (only_enc and not is_enc) or (skip_enc and is_enc):
                continue
            yield os.path.join(root, f)


def remove_empty_dirs(base):
    """Remove empty subfolders (bottom-up), then base itself if empty."""
    for root, dirs, _files in os.walk(base, topdown=False):
        for d in dirs:
            p = os.path.join(root, d)
            try:
                os.rmdir(p)
            except OSError:
                pass
    try:
        os.rmdir(base)
    except OSError:
        pass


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
    # Rename before removing so the original filename doesn't linger.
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


# ---------------------------------------------------------------- single item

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

    pw = ask_password(confirm=True)
    blob, key, payload = build_blob(pw, kind, os.path.basename(src), data)
    write_synced(out, blob)
    print("Encrypted -> " + out)

    if not delete_original:
        print("The original is untouched. Test decrypting before you delete it.")
        return

    print("Verifying the encrypted file on disk...")
    if not verify_on_disk(out, key, payload):
        sys.exit("Verification FAILED - original has NOT been deleted.")
    print("Verified OK.")

    what = "folder and EVERYTHING in it" if kind == KIND_FOLDER else "file"
    if not assume_yes and not ask_yes(["About to permanently delete the original " + what + ":",
                                       "  " + src]):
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

    pw = ask_password(confirm=False)
    try:
        kind, name, data = open_blob(pw, blob)
    except DecryptError as e:
        sys.exit(str(e))

    parts = safe_parts(name)
    if parts is None:
        sys.exit("Unsafe name stored in file: " + name)
    name = parts[-1]  # batch hidden-name files store 'sub/name' - use the name

    folder = os.path.dirname(os.path.abspath(src))
    out = out or os.path.join(folder, name)
    check_output(out, force)

    try:
        if kind == KIND_FOLDER:
            os.makedirs(out, exist_ok=True)
            safe_unzip(data, out)
        else:
            with open(out, "wb") as fh:
                fh.write(data)
    except DecryptError as e:
        sys.exit(str(e))
    print("Decrypted -> " + out)


# ---------------------------------------------------------------- batch

def _quiet(_msg):
    pass


def batch_encrypt_core(src, out, password, hide, force, delete_original, log=print):
    """Encrypt every file under src separately with one derived key.

    Returns a dict of counts. Raises ValueError for bad arguments.
    """
    src = os.path.abspath(src.rstrip("\\/"))
    if not os.path.isdir(src):
        raise ValueError("Batch mode needs a folder: " + src)
    if hide:
        out = os.path.abspath(out or src + "_hidden")
        if out == src or out.startswith(src + os.sep):
            raise ValueError("The output folder must be outside the folder being encrypted.")
        if os.path.isdir(out) and os.listdir(out) and not force:
            raise ValueError("Output folder already exists and is not empty: " + out +
                             "  (use --force to add to it)")
    elif out:
        raise ValueError("-o is only used with --hide-names (normal batch writes "
                         ".enc files next to each original).")

    files = list(iter_files(src, skip_enc=True))
    counts = {"total": len(files), "done": 0, "skipped": 0, "failed": 0,
              "deleted": 0, "out": out}
    if not files:
        return counts

    salt = os.urandom(SALT_LEN)
    key = derive_key(password, salt)  # once for the whole batch
    if hide:
        os.makedirs(out, exist_ok=True)

    for path in files:
        rel = os.path.relpath(path, src)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            if hide:
                name = rel.replace(os.sep, "/")
                while True:
                    target = os.path.join(out, os.urandom(8).hex() + ".enc")
                    if not os.path.exists(target):
                        break
            else:
                name = os.path.basename(path)
                target = path + ".enc"
                if os.path.exists(target) and not force:
                    log("  skip (already has .enc): " + rel)
                    counts["skipped"] += 1
                    continue
            blob, payload = seal(key, salt, KIND_FILE, name, data)
            write_synced(target, blob)
            counts["done"] += 1
            note = "  ->  " + os.path.basename(target) if hide else ""
            if delete_original:
                if not verify_on_disk(target, key, payload):
                    log("  VERIFY FAILED, original kept: " + rel)
                    counts["failed"] += 1
                    continue
                wipe_file(path)
                counts["deleted"] += 1
                note += "  (original deleted)"
            log("  ok: " + rel + note)
        except OSError as e:
            log("  FAILED: " + rel + "  (" + str(e) + ")")
            counts["failed"] += 1

    if delete_original and hide:
        remove_empty_dirs(src)
    return counts


def batch_decrypt_core(src, out, password, force, log=print):
    """Decrypt every .enc under src. Returns a dict of counts."""
    src = os.path.abspath(src.rstrip("\\/"))
    if not os.path.isdir(src):
        raise ValueError("Batch mode needs a folder: " + src)
    base = os.path.abspath(out or src)
    encs = list(iter_files(src, only_enc=True))
    counts = {"total": len(encs), "done": 0, "skipped": 0, "failed": 0,
              "bad_password": 0, "out": base}
    cache = {}

    for path in encs:
        rel = os.path.relpath(path, src)
        try:
            with open(path, "rb") as fh:
                blob = fh.read()
            kind, name, data = open_blob(password, blob, cache)
            parts = safe_parts(name)
            if parts is None:
                raise DecryptError("unsafe name stored in file")
            if len(parts) > 1:      # hidden-name file: full relative path stored
                target = os.path.join(base, *parts)
            else:                   # normal file: restore beside its .enc
                target = os.path.join(base, os.path.dirname(rel), parts[0])
            target = os.path.abspath(target)
            if not target.startswith(base + os.sep):
                raise DecryptError("unsafe output path")
            if os.path.exists(target) and not force:
                log("  skip (exists): " + os.path.relpath(target, base))
                counts["skipped"] += 1
                continue
            if kind == KIND_FOLDER:
                os.makedirs(target, exist_ok=True)
                safe_unzip(data, target)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as fh:
                    fh.write(data)
            counts["done"] += 1
            log("  ok: " + rel + "  ->  " + os.path.relpath(target, base))
        except DecryptError as e:
            if "Wrong password" in str(e):
                counts["bad_password"] += 1
            log("  FAILED: " + rel + "  (" + str(e) + ")")
            counts["failed"] += 1
        except OSError as e:
            log("  FAILED: " + rel + "  (" + str(e) + ")")
            counts["failed"] += 1
    return counts


def encrypt_batch(src, out, force, hide, delete_original, assume_yes):
    src_abs = os.path.abspath(src.rstrip("\\/"))
    if not os.path.isdir(src_abs):
        sys.exit("Batch mode needs a folder: " + src_abs)
    n = sum(1 for _ in iter_files(src_abs, skip_enc=True))
    if n == 0:
        sys.exit("No files to encrypt in " + src_abs)
    print(str(n) + " file(s) to encrypt in " + src_abs)
    if hide:
        print("Hidden names: output goes to " + os.path.abspath(out or src_abs + "_hidden"))
    if delete_original and not assume_yes:
        if not ask_yes(["Each original will be overwritten and deleted once its",
                        ".enc has been verified."]):
            sys.exit("Not confirmed - nothing done.")

    pw = ask_password(confirm=True)
    t0 = time.time()
    try:
        c = batch_encrypt_core(src_abs, out, pw, hide, force, delete_original)
    except ValueError as e:
        sys.exit(str(e))
    took = format(time.time() - t0, ".1f")
    print("")
    print("Encrypted " + str(c["done"]) + " of " + str(c["total"]) + " file(s) in " + took + "s"
          + ("; skipped " + str(c["skipped"]) if c["skipped"] else "")
          + ("; FAILED " + str(c["failed"]) if c["failed"] else "")
          + ("; originals deleted " + str(c["deleted"]) if delete_original else "") + ".")
    if hide:
        print("Encrypted files are in: " + c["out"])
        print("To restore:  python file_crypt.py decrypt-batch \"" + c["out"] +
              "\" -o \"<where to put them>\"")
    if c["failed"]:
        sys.exit(1)


def decrypt_batch(src, out, force):
    src_abs = os.path.abspath(src.rstrip("\\/"))
    if not os.path.isdir(src_abs):
        sys.exit("Batch mode needs a folder: " + src_abs)
    n = sum(1 for _ in iter_files(src_abs, only_enc=True))
    if n == 0:
        sys.exit("No .enc files found in " + src_abs)
    print(str(n) + " .enc file(s) to decrypt in " + src_abs)

    pw = ask_password(confirm=False)
    t0 = time.time()
    try:
        c = batch_decrypt_core(src_abs, out, pw, force)
    except ValueError as e:
        sys.exit(str(e))
    took = format(time.time() - t0, ".1f")
    print("")
    print("Decrypted " + str(c["done"]) + " of " + str(c["total"]) + " file(s) in " + took + "s"
          + ("; skipped " + str(c["skipped"]) if c["skipped"] else "")
          + ("; FAILED " + str(c["failed"]) if c["failed"] else "") + ".")
    print("Output folder: " + c["out"])
    if c["failed"] and c["bad_password"] == c["total"]:
        print("Every file was rejected - most likely the wrong password.")
    if c["failed"]:
        sys.exit(1)


# ---------------------------------------------------------------- selftest

def selftest():
    print("file_crypt " + VERSION + " self-test  (format " + FORMAT_VERSION + ")")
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
        line = "  [" + ("PASS" if ok else "FAIL") + "] " + label + "  (" + format(took, ".1f") + "s)"
        if detail:
            line += "\n         -> " + detail
        print(line)
        results.append(ok)

    work = tempfile.mkdtemp(prefix="file_crypt_selftest_")
    pw = "selftest-" + os.urandom(6).hex()
    tree = {
        "a.txt": b"top level",
        os.path.join("sub", "b.csv"): b"x,y\n1,2\n",
        os.path.join("sub", "deeper", "c.bin"): os.urandom(5000),
    }

    def make_tree(root):
        for rel, content in tree.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "wb") as fh:
                fh.write(content)

    def compare_tree(root):
        for rel, content in tree.items():
            p = os.path.join(root, rel)
            if not os.path.isfile(p):
                raise AssertionError("Missing after restore: " + rel)
            with open(p, "rb") as fh:
                if fh.read() != content:
                    raise AssertionError("Restored file differs: " + rel)

    def t_known_answer():
        kind, name, data = open_blob(KAT_PHRASE, bytes.fromhex(KAT_BLOB_HEX))
        if kind != KIND_FILE or name != KAT_NAME or data != KAT_DATA:
            raise AssertionError("Sample decrypted to unexpected content")

    def t_file_roundtrip():
        data = os.urandom(200000) + "£ ünïcode ✓".encode("utf-8")
        blob, _k, _p = build_blob(pw, KIND_FILE, "sample.bin", data)
        enc = os.path.join(work, "sample.bin.enc")
        write_synced(enc, blob)
        with open(enc, "rb") as fh:
            kind, name, back = open_blob(pw, fh.read())
        if kind != KIND_FILE or name != "sample.bin" or back != data:
            raise AssertionError("Decrypted file does not match the original")

    def t_folder_roundtrip():
        src = os.path.join(work, "folder")
        make_tree(src)
        blob, _k, _p = build_blob(pw, KIND_FOLDER, "folder", zip_folder(src))
        _kind, _name, data = open_blob(pw, blob)
        dest = os.path.join(work, "restored")
        os.makedirs(dest)
        safe_unzip(data, dest)
        compare_tree(dest)

    def t_batch_inplace():
        src = os.path.join(work, "batch_plain")
        make_tree(src)
        c = batch_encrypt_core(src, None, pw, False, False, False, log=_quiet)
        if c["done"] != len(tree) or c["failed"]:
            raise AssertionError("Batch encrypt counts wrong: " + str(c))
        for rel in tree:
            if not os.path.isfile(os.path.join(src, rel + ".enc")):
                raise AssertionError("No .enc beside " + rel)
        dest = os.path.join(work, "batch_plain_restored")
        d = batch_decrypt_core(src, dest, pw, False, log=_quiet)
        if d["done"] != len(tree) or d["failed"]:
            raise AssertionError("Batch decrypt counts wrong: " + str(d))
        compare_tree(dest)

    def t_batch_hidden():
        src = os.path.join(work, "batch_secret")
        out = os.path.join(work, "batch_secret_hidden")
        make_tree(src)
        c = batch_encrypt_core(src, out, pw, True, False, True, log=_quiet)
        if c["done"] != len(tree) or c["deleted"] != len(tree) or c["failed"]:
            raise AssertionError("Hidden batch counts wrong: " + str(c))
        if os.path.exists(src):
            raise AssertionError("Originals/folders were not removed")
        names = os.listdir(out)
        if len(names) != len(tree) or not all(HIDDEN_NAME_RE.match(n) for n in names):
            raise AssertionError("Output names are not hidden: " + str(names))
        dest = os.path.join(work, "batch_secret_restored")
        d = batch_decrypt_core(out, dest, pw, False, log=_quiet)
        if d["done"] != len(tree) or d["failed"]:
            raise AssertionError("Hidden batch decrypt counts wrong: " + str(d))
        compare_tree(dest)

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
        check("Batch encrypt -> decrypt (in place)", t_batch_inplace)
        check("Batch with hidden names + delete originals", t_batch_hidden)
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


# ---------------------------------------------------------------- CLI

def main():
    p = argparse.ArgumentParser(description="Encrypt/decrypt files or folders with a password.")
    p.add_argument("mode", choices=["encrypt", "decrypt", "encrypt-batch",
                                    "decrypt-batch", "selftest"])
    p.add_argument("path", nargs="?",
                   help="file or folder to encrypt, .enc file to decrypt, or folder for batch")
    p.add_argument("-o", "--output", help="output path/folder")
    p.add_argument("--force", action="store_true", help="overwrite outputs that already exist")
    p.add_argument("--delete-original", action="store_true",
                   help="after a verified encrypt, overwrite and delete the original(s)")
    p.add_argument("--yes", action="store_true",
                   help="skip the YES confirmation for --delete-original")
    p.add_argument("--hide-names", action="store_true",
                   help="encrypt-batch: write random-named .enc files into a separate folder")
    a = p.parse_args()

    if a.mode == "selftest":
        sys.exit(selftest())
    if not a.path:
        p.error("a path is required for " + a.mode)
    if a.hide_names and a.mode != "encrypt-batch":
        sys.exit("--hide-names only applies to encrypt-batch.")
    if a.delete_original and a.mode not in ("encrypt", "encrypt-batch"):
        sys.exit("--delete-original only applies to encrypt and encrypt-batch.")

    if a.mode == "encrypt":
        encrypt(a.path, a.output, a.force, a.delete_original, a.yes)
    elif a.mode == "decrypt":
        decrypt(a.path, a.output, a.force)
    elif a.mode == "encrypt-batch":
        encrypt_batch(a.path, a.output, a.force, a.hide_names, a.delete_original, a.yes)
    else:
        decrypt_batch(a.path, a.output, a.force)


if __name__ == "__main__":
    main()
