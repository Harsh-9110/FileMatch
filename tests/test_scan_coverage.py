import ctypes, io, os, runpy, shutil, tempfile
from pathlib import Path
from unittest.mock import patch

app=runpy.run_path('FileMatch.pyw')
Scan,File=app['Scan'],app['File']
with tempfile.TemporaryDirectory(dir=Path.cwd(),prefix='scan-coverage-') as tmp:
    root=Path(tmp).resolve()
    first=root/'first'; second=root/'second'
    first.mkdir(); second.mkdir()
    deep=second.joinpath(*['level'+str(i) for i in range(25)])
    deep.mkdir(parents=True)
    expected=[]
    for index,ext in enumerate(['.mp4','.mkv','.ts','.mxf','.3g2','.pdf','.psd','.custom','']):
        source=first/('original'+ext)
        source.write_bytes((b'coverage-'+str(index).encode()+b'-')*180000)
        target=deep/('completely-renamed'+ext)
        shutil.copyfile(source,target)
        expected.append({source,target})
    # Names, extensions and the selected root do not define a match.
    (first/'name.pdf').write_bytes(b'cross-extension content')
    (second/'unrelated-name.bin').write_bytes(b'cross-extension content')
    expected.append({first/'name.pdf',second/'unrelated-name.bin'})
    # Same name/size, different bytes must stay separate.
    (first/'not-a-match.mp4').write_bytes(b'abcd')
    (second/'not-a-match.mp4').write_bytes(b'abce')
    protected=first/'node_modules'; protected.mkdir()
    for name in ('one.js','two.js'):(protected/name).write_bytes(b'protected copy content')
    (second/'personal.js').write_bytes(b'protected copy content')
    expected.append({protected/'one.js',protected/'two.js',second/'personal.js'})
    hidden=first/'hidden'; hidden.mkdir()
    (hidden/'private.dat').write_bytes(b'hidden test content')
    (second/'renamed-hidden.dat').write_bytes(b'hidden test content')
    set_attributes=ctypes.windll.kernel32.SetFileAttributesW
    assert set_attributes(str(hidden),2)
    expected.append({hidden/'private.dat',second/'renamed-hidden.dat'})
    empty=first/'empty'; empty.touch()
    try:
        scan=Scan(); scan.run([first,second,deep,first])
        actual=[{p.path for p in group} for _,group in scan.groups]
        assert len(actual)==len(expected),(len(actual),len(expected),scan.report())
        assert all(paths in actual for paths in expected),actual
        assert scan.count==27,scan.count  # overlapping roots counted once
        assert scan.types['Videos']==12,scan.types
        assert scan.types['Other']>=5,scan.types
        assert scan.reasons and 'Empty' in scan.report()
        records={p.path:p for _,group in scan.groups for p in group}
        assert not records[protected/'one.js'].safe
        assert not records[protected/'two.js'].safe
        assert not records[hidden/'private.dat'].safe
        assert records[second/'personal.js'].safe
        protected_group=next(group for _,group in scan.groups if any(p.path==protected/'one.js' for p in group))
        assert not protected_group[0].safe  # protected copy stays in place
        actions=[]
        h=next(h for h,group in scan.groups if group==protected_group)
        readonly=next(p for p in protected_group[1:] if not p.safe)
        try:app['clean_one'](h,protected_group[0],readonly,action=actions.append)
        except OSError:pass
        else:raise AssertionError('Protected copy was not blocked')
        assert not actions and readonly.path.exists()
        personal=records[second/'personal.js']
        app['clean_one'](h,protected_group[0],personal,action=actions.append)
        assert actions==[personal.path]  # validation only, no real recycling
        # Unavailable folders are recorded, rather than presented as fully scanned.
        missing=Scan(); missing.run([root/'missing'])
        assert missing.skipped and 'Cannot read folder' in missing.report()
        # External storage is rejected before directory contents are enumerated.
        visited=[]
        real_scandir=os.scandir
        def inspect(path):
            visited.append(Path(path))
            return real_scandir(path)
        with patch.dict(Scan.run.__globals__,{'internal_drive':lambda drive:False}),patch.object(os,'scandir',inspect):
            external=Scan(); external.run([first])
        assert not visited and external.count==0 and external.skipped==1
    finally:
        set_attributes(str(hidden),128)

# Cancellation during a large file does not wait for the entire file to finish.
checks=[]
def stop():
    checks.append(1)
    return len(checks)>1
try:app['digest'](io.BytesIO(b'x'*(4*1024*1024)),stop)
except InterruptedError:pass
else:raise AssertionError('Hashing did not stop between chunks')
checks.clear()
try:app['equal'](io.BytesIO(b'x'*(2*1024*1024)),io.BytesIO(b'x'*(2*1024*1024)),stop)
except InterruptedError:pass
else:raise AssertionError('Byte comparison did not stop between chunks')
print('PASS renamed copies, 25 nested levels, cross-root and cross-extension matches, video formats, hidden/protected review, cancellation and external exclusion')
