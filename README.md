# FileMatch

Find exact duplicate photos, documents, videos and other files on internal Windows drives.

**by Harsh Trivedi**

[Microsoft Store](https://apps.microsoft.com/detail/9NFKW96Z2T58) · [Download Windows x64 EXE](https://github.com/Harsh-9110/FileMatch/releases/latest/download/FileMatch.exe) · [Releases](https://github.com/Harsh-9110/FileMatch/releases)

The standalone EXE is unsigned. If Windows blocks it, use the Microsoft Store edition and keep Windows security enabled.

## Screenshots

These screenshots show FileMatch 1.0.5 with sample files. Select any image to see it at full size.

| Choose how to scan | Review duplicate copies |
| :---: | :---: |
| [![FileMatch home screen with Quick scan, Choose folders and Whole PC](assets/screenshots/01-Start.png)](assets/screenshots/01-Start.png) | [![Three identical videos in different folders, with one kept and two selected for the Recycle Bin](assets/screenshots/02-Duplicates.png)](assets/screenshots/02-Duplicates.png) |
| **Explore large files** | **Track scan progress** |
| [![Large files over 1 GB sorted by size, with filters for drive and file type](assets/screenshots/03-Large-files.png)](assets/screenshots/03-Large-files.png) | [![Quick scan comparing file contents with a progress bar, file count, matching groups and elapsed time](assets/screenshots/04-Scan-progress.png)](assets/screenshots/04-Scan-progress.png) |

## Version 1.0.5

- Quick scan skips hidden, application and system folders. Whole PC includes all verified internal drives, including protected folders where accessible. Choose folders starts a separate list. Browse or paste paths, add multiple folders, then click Scan folders. Each tab has its own scope.
- Matches are independent of file names, extensions and folders. All regular nonempty file types are included, including extensionless files and additional video formats.
- Subfolders and hidden files are inspected. A scan report lists selected roots, file types, skipped entries and review-only copies.
- USB drives, external storage, memory cards and network locations are excluded. Storage-bus checks also reject USB hard disks that Windows labels as fixed drives. Unverifiable drives are skipped.
- Large files are sampled to rule out mismatches. Exact matches require a full byte comparison. FileMatch also checks SHA-256 before recycling duplicates. Edited or recompressed media is not an exact duplicate. Hard links, junctions, cloud placeholders and inaccessible entries are skipped.
- Duplicates keeps one copy per group. Select all extras covers eligible copies across all scanned groups, and Select filtered covers all matching pages. Find extras searches the names and paths of extra copies. After cleanup the current results are updated without a full rescan. New scans reset old result filters.
- Large files supports individual selection and moving selected files to the Recycle Bin after a separate confirmation. These files do not need to be duplicates. Changing filters clears selections that leave the view.
- Protected system/application files, hidden/read-only files and virtual disks are review-only. Docker/WSL disk images cannot be removed by FileMatch.
- Large-video scanning can be stopped between read chunks. Reading all internal drives may take time.

Version 1.0.5 is an update build. Store availability depends on Microsoft's certification and rollout. GitHub EXEs are unsigned and can be blocked by Windows. Keep Windows security protections enabled.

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

