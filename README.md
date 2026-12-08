# File Crypt

Password-based encryption for files and folders on Windows. Encrypt on one PC, decrypt on another - all you need is the same script and the same passphrase.

> **If you lose the passphrase, the data cannot be recovered.** No copy of it is stored anywhere.

Version 1.1.0 - file format `FCR1` (unchanged since 1.0, so older `.enc` files still open).

---

## What's in the folder

Keep all three program files together in one folder.

| File | What it does |
|---|---|
| `file_crypt.py` | The program itself (encrypt, decrypt, batch, self-test) |
| `file_crypt.bat` | Double-click launcher with a menu; also accepts drag-and-drop |
| `file_crypt_sendto.bat` | Adds or removes "File Crypt" in the right-click **Send to** menu |
| `README.md` | This file |

**Getting it on another PC:**

```
git clone https://github.com/isntittimeu/file-crypt.git
```

The repo is private, so sign in to GitHub when git asks. To update an existing copy later, run `git pull` in the folder.

---

## Setting up a new PC

1. **Install Python 3** from [python.org](https://www.python.org/downloads/).
   - Tick **"Add python.exe to PATH"** during setup.
   - If typing `python` opens the Microsoft Store, install from python.org instead.
2. **Get the files** with `git clone` (above), or copy them into one folder from a USB stick.
3. **Run the self-test**: double-click `file_crypt.bat` and choose **7**. The first run installs the `cryptography` library automatically if it's missing.
4. Check it says **ALL 8 CHECKS PASSED**.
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
| 4 | Batch encrypt - every file in a folder separately, `.enc` next to each |
| 5 | Batch encrypt with **hidden names** |
| 6 | Batch decrypt a folder of `.enc` files |
| 7 | Self-test |
| 8 | Exit |

Options 4 and 5 ask whether to delete each original once its `.enc` is verified.
After choosing, drag the file or folder into the window (or paste its path) and press Enter.

### Drag and drop

Drop one or more files or folders onto `file_crypt.bat`.
- `.enc` files are **decrypted**
- everything else is **encrypted**
- originals are **never deleted** this way
- the passphrase is asked for once per item - use batch mode for many files

### Right-click > Send to > File Crypt

Same behaviour as drag and drop. On Windows 11, click **Show more options** first.

### Command line

```
python file_crypt.py encrypt "C:\path\to\report.xlsx"
python file_crypt.py encrypt "C:\path\to\MyFolder"
python file_crypt.py encrypt "C:\path\to\report.xlsx" --delete-original
python file_crypt.py decrypt "C:\path\to\report.xlsx.enc"

python file_crypt.py encrypt-batch "C:\path\to\MyFolder"
python file_crypt.py encrypt-batch "C:\path\to\MyFolder" --hide-names
python file_crypt.py encrypt-batch "C:\path\to\MyFolder" --hide-names -o "D:\Vault" --delete-original
python file_crypt.py decrypt-batch "C:\path\to\MyFolder_hidden" -o "C:\path\to\Restored"

python file_crypt.py selftest
```

| Option | Meaning |
|---|---|
| `-o PATH` | Output path or folder (see each command for the default) |
| `--force` | Overwrite outputs that already exist |
| `--delete-original` | After a verified encrypt, overwrite and delete the original(s) |
| `--yes` | Skip the "type YES" confirmation (not recommended) |
| `--hide-names` | `encrypt-batch` only: random file names in a separate folder |

On Mac or Linux, use `python3 file_crypt.py ...` - the `.bat` files are Windows-only.

---

## Which mode should I use?

| | Folder mode (`encrypt` on a folder) | Batch | Batch + hidden names |
|---|---|---|---|
| Output | One `MyFolder.enc` | `report.xlsx.enc` next to each file | `3f9a1c0e7b2d4a6f.enc` ... in `MyFolder_hidden` |
| Get one file back | Decrypt the whole folder | Decrypt just that file | Decrypt the folder (names are hidden) |
| Names and folder layout | Hidden | **Visible** | Hidden |
| Number and sizes of files | Hidden | Visible | Visible |
| Memory use | Whole folder at once | One file at a time | One file at a time |
| Corruption risk | Can lose everything | One file only | One file only |
| Best for | Archiving, moving to another PC | A working folder you dip into | Sensitive filenames |

---

## What each command does

**Encrypt** - a file becomes `name.ext.enc`; a folder is zipped and becomes `FolderName.enc`. You type the passphrase twice at a hidden prompt.

**Decrypt** - restores the original file or folder next to the `.enc` file, using its original name. It won't overwrite anything unless you add `--force`. It also works on a single file from a batch.

**Encrypt-batch** - asks for the passphrase once, then encrypts every file in the folder and its subfolders separately. Existing `.enc` files are skipped. The slow key step is done once per batch, so even hundreds of files are quick.
- **Normal:** each file gets a `.enc` beside it; folders stay as they are.
- **Hidden names:** every `.enc` goes flat into a separate folder (default `MyFolder_hidden`, or `-o`) with a random name. The real name and subfolder path are stored *inside* the encryption. With `--delete-original` the emptied source folders are removed too.

**Decrypt-batch** - asks for the passphrase once and decrypts every `.enc` under a folder, rebuilding the original subfolders. Output goes to `-o`, or alongside the `.enc` files if not given. Nothing is overwritten unless you add `--force`.

**Delete original** - in order:
1. Encrypts and writes the `.enc` file
2. Reads it back from disk and checks it decrypts to an exact match (keeps the original if not)
3. Asks you to type `YES` (once, for a batch)
4. Overwrites the original with random data, renames it, then deletes it

**Self-test** - runs eight checks in a temporary folder (your files are never touched):
1. A built-in sample decrypts correctly (proves cross-PC compatibility)
2. File round trip
3. Folder round trip
4. Batch round trip (in place)
5. Batch with hidden names and delete originals
6. Wrong passphrase is rejected
7. Tampered file is rejected
8. Secure delete removes a file

---

## How it works

- **Encryption:** AES-256-GCM. It also detects tampering, so a wrong passphrase or a modified file gives a clear error rather than garbage.
- **Passphrase to key:** scrypt (about 128 MB of memory per attempt), which makes guessing slow and expensive.
- **File format `FCR1`:** each `.enc` file stores its salt and a unique random nonce, so nothing is tied to a particular PC. Files from one batch share a salt (that's what makes batches fast); every file still has its own nonce.
- **Passphrase tips:** use 12+ characters, e.g. four unrelated words.

---

## Limits

- **Lose the passphrase and the data is gone.**
- **Large files:** each file is loaded into memory, so it's fine for documents but not for single files of several GB.
- **Hidden names don't hide everything:** the number of files and their approximate sizes are still visible.
- **Secure delete is best-effort.** Old copies may survive on SSDs, in OneDrive or other synced folders (version history), and in Windows backups or shadow copies. Full-disk encryption (BitLocker) covers those cases.
- **Keep versions in sync.** If the script is updated, `git pull` on every PC.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "Python was not found on PATH" | Reinstall Python from python.org with **Add to PATH** ticked |
| "cryptography library is missing" and install fails | Run `python -m pip install --user cryptography` |
| "Wrong password, or the file has been modified/corrupted" | Check the passphrase (it's case-sensitive); re-copy the `.enc` file if it may be damaged |
| "Every file was rejected - most likely the wrong password" | Batch decrypt: re-run with the correct passphrase |
| "Output already exists" / "skip (exists)" | Move or rename the existing file, or add `--force` |
| "The output folder must be outside the folder being encrypted" | Pick an `-o` folder that isn't inside the source |
| "Delete stopped part-way" or "FAILED" on a file | A file was probably open (e.g. in Excel). Close it and re-run - finished files are skipped |
| Send to entry does nothing | You moved the folder - run `file_crypt_sendto.bat` again |

---

## Work data

Use this for **personal files only**. Amazon data must not be moved to a personal PC, even encrypted - use BitLocker, Office encryption or an approved sharing tool for work files.
