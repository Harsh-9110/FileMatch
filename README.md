# FileMatch

Find exact duplicate photos, documents and videos, or browse large files by size, type and drive. FileMatch runs locally on 64-bit Windows.

[Download the portable ZIP](https://github.com/Harsh-9110/FileMatch/releases/latest/download/FileMatch-Windows-x64.zip) · [Release notes](https://github.com/Harsh-9110/FileMatch/releases)

1. Download **FileMatch-Windows-x64.zip**.
2. Right-click it in File Explorer and choose **Extract All**.
3. Open **Start FileMatch.cmd** in the extracted FileMatch folder. Keep the app folder beside it.

No Python installation is needed. The portable app opened on the maintainer laptop
while the standalone EXE was blocked. Other security policies may still block
scripts or runtime components, so compatibility is not guaranteed on every PC.

The separate **FileMatch.exe** download remains unsigned and can be blocked by
Smart App Control. SignPath approval and a signed release are pending.

- **Duplicates** compares file contents byte for byte. Choose folders and scan, then review which copy to keep. **Select shown** follows filters. **Select all extras** includes all scanned groups.
- **Large files** is read-only. Double-click a row to locate the file in Explorer.

Review paths and back up important files before confirming a move to the Recycle Bin. Identical files may belong to separate projects.

**Compatibility**  
This build is unsigned. Windows Application Control blocked the launch test on the build PC. Source tests passed, but standalone startup is unverified. If your device blocks it, leave its security protections in place.


## Source and license

FileMatch's own code is available under the [MIT license](LICENSE).
[Third-party notices](NOTICES.txt) retain the licenses of the bundled runtime,
Pillow and PyInstaller bootloader.

## Run from source

Use Windows x64 and Python 3.14.0.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe FileMatch.pyw
```

## Build the single EXE

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -I tests/run.py
.\.venv\Scripts\python.exe -I build.py
```

The unsigned result is dist/FileMatch.exe.
The [Windows build workflow](.github/workflows/build.yml) uses the same commands.
Its artifacts include the EXE and checksum. The historical v1.0.0 asset was built
locally, so its bytes can differ from a later CI build.

## Code signing policy

FileMatch is applying to SignPath Foundation. Acceptance and signed releases
are pending. See the [code signing policy](CODE_SIGNING.md), including the
planned SignPath attribution, maintainer roles and release approval process.

## Privacy and removal

[Privacy policy](PRIVACY.md). FileMatch runs locally.
To remove a downloaded copy, close the app and delete the EXE.
The Large files tab can show essential application data, so inspect its location
before removing files through Windows.

Mac support is under development and has no tested public build yet.
