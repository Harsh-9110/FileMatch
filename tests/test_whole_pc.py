import runpy,tempfile
from pathlib import Path
from unittest.mock import patch

app=runpy.run_path('FileMatch.pyw')
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp).resolve(); first=root/'first'; second=root/'second'
    first.mkdir(); second.mkdir()
    for location,name in ((first,'movie.mkv'),(second,'renamed.mkv')):
        (location/name).write_bytes(b'test movie copy')
    for location,name in ((first,'file.custom'),(second,'different.custom')):
        (location/name).write_bytes(b'test arbitrary copy')
    r=app['tk'].Tk(); r.withdraw()
    errors=[]; done=[]
    r.report_callback_exception=lambda *args:errors.append(args)
    with patch.dict(app['Window'].__init__.__globals__,{'scan_drives':lambda:[first,second]}):
        w=app['Window'](r)
        assert w.roots==[first,second]
        w.kind.set('PDFs'); w.scope.current(1); w.filter()
        w.wholebtn.invoke()
        assert w.kind.current()==w.scope.current()==0
        assert str(w.wholebtn['state'])=='disabled'
        def check():
            if w.busy:r.after(100,check); return
            assert len(w.groups)==2 and len(w.visible)==2 and not w.marked
            assert str(w.reportbtn['state'])=='normal'
            report=w.job.report()
            assert str(first) in report and str(second) in report and 'Videos: 2' in report
            w.reportbtn.invoke()
            assert any(child.winfo_class()=='Toplevel' and child.title()=='FileMatch scan report' for child in r.winfo_children())
            done.append(True); r.destroy()
        r.after(250,check); r.after(10000,r.destroy); r.mainloop()
    assert done and not errors,errors
print('PASS whole-PC root selection, stale-filter reset, recursive cross-folder results and report UI')
