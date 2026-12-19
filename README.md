# FileMatch

Find exact duplicate photos, documents, videos and other files on internal Windows drives.

**by Harsh Trivedi**

[Microsoft Store](https://apps.microsoft.com/detail/9NFKW96Z2T58) · [Source releases](https://github.com/Harsh-9110/FileMatch/releases)

## Version 1.0.3

- Scan defaults to all verified internal drives. Whole PC refreshes that scope, and Choose folders limits it.
- Matches are independent of file names, extensions and folders. All regular nonempty file types are included, including extensionless files and additional video formats.
- Subfolders and hidden files are inspected. A scan report lists selected roots, file types, skipped entries and review-only copies.
- USB drives, external storage, memory cards and network locations are excluded. Storage-bus checks also reject USB hard disks that Windows labels as fixed drives. Unverifiable drives are skipped.
- Matching uses size, SHA-256 and a full byte comparison. Edited or recompressed media is not an exact duplicate. Hard links, junctions, cloud placeholders and inaccessible entries are skipped.
- Duplicates keeps one copy per group. Select all extras covers eligible copies across all scanned groups, and Select shown follows filters. New scans reset old result filters.
- Large files supports individual selection and moving selected files to the Recycle Bin after a separate confirmation. These files do not need to be duplicates. Changing filters clears selections that leave the view.
- Protected system/application files, hidden/read-only files and virtual disks are review-only. Docker/WSL disk images cannot be removed by FileMatch.
- Large-video scanning can be stopped between read chunks. Reading all internal drives may take time.

Version 1.0.3 is an update build. Store availability depends on Microsoft's certification and rollout. Historical GitHub EXEs are unsigned and can be blocked by Windows. Keep Windows security protections enabled.

Review paths and keep backups before confirming a move. Identical files can serve different projects. FileMatch never deliberately falls back to permanent deletion. Files that exceed the Windows Recycle Bin limit may be refused. Moving files to the Bin does not free their space until you empty it using Windows.

## Source and build

FileMatch code is [MIT licensed](LICENSE). Bundled component licenses are in [NOTICES.txt](NOTICES.txt).

Use Windows x64 and Python 3.14.0, install requirements-build.txt in a virtual environment, then run:

```powershell
python -I tests/run.py
python -I build.py
```

The single EXE is produced under dist and is unsigned. Microsoft Store MSIX uploads use the exact reserved product identity and are signed by the Store after approval. macOS has no tested public release.

[Privacy policy](PRIVACY.md) · [Support](https://github.com/Harsh-9110/FileMatch/issues)

