# File Crypt

Password-based encryption for files and folders on Windows. Encrypt on one PC, decrypt on another - all you need is the same script and the same password.

> **If you lose the password, the data cannot be recovered.** No copy of it is stored anywhere.

---

## What's in the folder

Keep all three files together in one folder.

| File | What it does |
|---|---|
| `file_crypt.py` | The program itself (encrypt, decrypt, self-test) |
| `file_crypt.bat` | Double-click launcher with a menu; also accepts drag-and-drop |
| `file_crypt_sendto.bat` | Adds or removes "File Crypt" in the right-click **Send to** menu |
| `README.md` | This file |

**Getting it on another PC:**

```
git clone https://github.com/isntittimeu/file-crypt.git
```

The repo is private, so sign in to GitHub when git asks.

---

## Setting up a new PC

1. **Install Python 3** from [python.org](https://www.python.org/downloads/).
   - Tick **"Add python.exe to PATH"** during setup.
   - If typing `python` opens the Microsoft Store, install from python.org instead.
2. **Copy the files** into one folder (e.g. `Documents\Scripts`). Use a USB stick or a personal cloud account.
3. **Run the self-test**: double-click `file_crypt.bat` and choose **4**. The first run installs the `cryptography` library automatically if it's missing.
4. Check it says **ALL 6 CHECKS PASSED**.
5. *(Optional)* Double-click `file_crypt_sendto.bat` and choose **1** to add the right-click menu entry.
6. **Test across PCs**: encrypt a spare file on one PC and decrypt it on the other before relying on it.

---

## Using it

### Launcher menu (double-click `file_crypt.bat`)

| Option | Action |
|---|---|
| 1 | Encrypt a file or folder (original kept) |
| 2 | Encrypt and **delete** the original |
| 3 | Decrypt a `.enc` file |
| 4 | Self-test |
| 5 | Exit |

After choosing, drag the file or folder into the window (or paste its path) and press Enter.

### Drag and drop

Drop one or more files or folders onto `file_crypt.bat`.
- `.enc` files are **decrypted**
- everything else is **encrypted**
- originals are **never deleted** this way

### Right-click > Send to > File Crypt

Same behaviour as drag and drop. On Windows 11, click **Show more options** first.

### Command line

```
python file_crypt.py encrypt "C:\path\to\report.xlsx"
python file_crypt.py encrypt "C:\path\to\MyFolder"
python file_crypt.py encrypt "C:\path\to\report.xlsx" --delete-original
python file_crypt.py decrypt "C:\path\to\report.xlsx.enc"
python file_crypt.py selftest
```

| Option | Meaning |
|---|---|
| `-o PATH` | Choose the output path (default: next to the input) |
| `--force` | Overwrite the output if it already exists |
| `--delete-original` | After a verified encrypt, overwrite and delete the original |
| `--yes` | Skip the "type YES" confirmation (not recommended) |

On Mac or Linux, use `python3 file_crypt.py ...` - the `.bat` files are Windows-only.

---

## What each command does

**Encrypt** - a file becomes `name.ext.enc`; a folder is zipped and becomes `FolderName.enc`. You type the password twice at a hidden prompt.

**Decrypt** - restores the original file or folder next to the `.enc` file, using its original name. It won't overwrite anything unless you add `--force`.

**Delete original** - in order:
1. Encrypts and writes the `.enc` file
2. Reads it back from disk and checks it decrypts to an exact match (stops if not)
3. Asks you to type `YES`
4. Overwrites each original file with random data, renames it, then deletes it

**Self-test** - runs six checks in a temporary folder (your files are never touched):
1. A built-in sample decrypts correctly (proves cross-PC compatibility)
2. File round trip
3. Folder round trip
4. Wrong password is rejected
5. Tampered file is rejected
6. Secure delete removes a file

---

## How it works

- **Encryption:** AES-256-GCM. It also detects tampering, so a wrong password or a modified file gives a clear error rather than garbage.
- **Password to key:** scrypt (about 128 MB of memory per attempt), which makes guessing passwords slow and expensive.
- **File format `FCR1`:** each `.enc` file stores its own random salt and nonce, so nothing is tied to a particular PC.
- **Password tips:** use a passphrase of 12+ characters, e.g. four unrelated words.

---

## Limits

- **Lost password = lost data.**
- **Large files:** the whole file is loaded into memory, so it's fine for documents but not for files of several GB.
- **Secure delete is best-effort.** Old copies may survive on SSDs, in OneDrive or other synced folders (version history), and in Windows backups or shadow copies. Full-disk encryption (BitLocker) covers those cases.
- **Keep versions in sync.** If the script is updated, update the copy on every PC.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "Python was not found on PATH" | Reinstall Python from python.org with **Add to PATH** ticked |
| "cryptography library is missing" and install fails | Run `python -m pip install --user cryptography` |
| "Wrong password, or the file has been modified/corrupted" | Check the password (it's case-sensitive); re-copy the `.enc` file if it may be damaged |
| "Output already exists" | Move or rename the existing file, or add `--force` |
| "Delete stopped part-way" | A file was probably open (e.g. in Excel). Close it and delete the rest manually - the `.enc` is already complete and verified |
| Send to entry does nothing | You moved the folder - run `file_crypt_sendto.bat` again |

---

## Work data

Use this for **personal files only**. Amazon data must not be moved to a personal PC, even encrypted - use BitLocker, Office encryption or an approved sharing tool for work files.
