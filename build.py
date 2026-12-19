from pathlib import Path
import os,sys,subprocess
ROOT=Path(__file__).resolve().parent
if sys.platform!='win32':
    raise SystemExit('The release build requires Windows x64.')
os.environ['PYINSTALLER_CONFIG_DIR']=str(ROOT/'.pyinstaller')
subprocess.run([
    sys.executable,'-I','-m','PyInstaller','--noconfirm','--clean',
    '--onefile','--windowed','--noupx','--name','FileMatch',
    '--icon',str(ROOT/'assets/FileMatch.ico'),
    '--version-file',str(ROOT/'assets/version.txt'),
    '--add-data',str(ROOT/'NOTICES.txt')+':.',
    '--distpath',str(ROOT/'dist'),'--workpath',str(ROOT/'build'),
    '--specpath',str(ROOT/'build'),str(ROOT/'FileMatch.pyw')
],cwd=ROOT,check=True)
print('Built dist/FileMatch.exe. This build is unsigned.')
