import runpy,tempfile,hashlib,ctypes
from pathlib import Path
from unittest.mock import patch
app=runpy.run_path('FileMatch.pyw')
with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
    root=Path(temp).resolve()
    # Equal samples, distinct unsampled bytes, and two pairs in the same bucket.
    for i in range(5):
        with (root/f'{i}.mkv').open('wb') as f:
            f.seek(5*1024*1024-1);f.write(b'x')
            f.seek(1550000);f.write(bytes([i//2]))
    for i in range(18):
        (root/f'crowded{i}').write_bytes(bytes([i//2])*140000)
    for name in ['Windows','Program Files','EFI','System32']:
        (root/name).mkdir()
        (root/name/'sample.txt').write_bytes(b'protected')
    for name in ['bootmgr','sample.sys','driver.dll','sample.vhdx','system-attribute.txt','keeper.txt']:
        (root/name).write_bytes(b'protected')
    set_attr=ctypes.windll.kernel32.SetFileAttributesW
    path=root/'system-attribute.txt'
    assert set_attr(str(path),4)
    try:
        scan=app['Scan']()
        scan.run([root])
        assert len(scan.groups)==12,(scan.report(),len(scan.groups))
        for h,group in scan.groups:
            assert all(hashlib.sha256(p.path.read_bytes()).digest()==h for p in group)
        h,group=next((h,group) for h,group in scan.groups if len(group)>2)
        keeper=next(p for p in group if p.path.name=='keeper.txt')
        assert keeper.safe
        actions=[]
        for p in group:
            if p==keeper:continue
            assert not p.safe,p
            forged=app['File'](p.path,p.sig,True)
            for fn,args in [(app['recycle_large'],(forged,)),(app['clean_one'],(h,keeper,forged))]:
                try:fn(*args,action=actions.append)
                except OSError:pass
                else:raise AssertionError(p)
            assert not actions and p.path.exists()
        with patch.dict(app['LargeScan'].run.__globals__,{'LIMITS':(0,)}):
            large=app['LargeScan']();large.run([root])
            assert all(not p.safe for p in large.files if p.size==9 and p.path!=keeper.path)
    finally:set_attr(str(path),128)
print('PASS exact streaming partitions, crowded bins, system files and both cleanup guards')
