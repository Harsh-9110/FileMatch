from pathlib import Path
import subprocess,sys
root=Path(__file__).resolve().parents[1]
for file in sorted((root/'tests').glob('test_*.py')):
    print(file.name,flush=True)
    subprocess.run([sys.executable,'-I',str(file)],cwd=root,check=True,timeout=40)
