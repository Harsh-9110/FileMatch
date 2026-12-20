import runpy,tempfile
from pathlib import Path
from unittest.mock import patch
app=runpy.run_path('FileMatch.pyw')
tk=app['tk']
def controls(win):
    for child in win.winfo_children():
        yield child
        yield from controls(child)
def dialog():
    win=next(c for c in r.winfo_children() if isinstance(c,tk.Toplevel))
    widgets=list(controls(win))
    return (next(c for c in widgets if isinstance(c,tk.Listbox)),
            next(c for c in widgets if isinstance(c,tk.Entry)),
            {c['text']:c for c in widgets if isinstance(c,tk.Button)})
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    base=Path(tmp).resolve()
    a,b,c=base/'folder a',base/'b',base/'outside'
    for p in (a,b,c):
        p.mkdir();(p/'file').write_bytes(b'copy')
    (a/'nested').mkdir()
    r=tk.Tk();r.withdraw()
    errors=[]
    r.report_callback_exception=lambda *args:errors.append(args)
    with patch.dict(app['Window'].__init__.__globals__,{'scan_drives':lambda:[base]}):
        w=app['Window'](r)
        w.folderbtn.invoke()
        box,entry,buttons=dialog()
        assert not box.size()
        with patch.object(app['filedialog'],'askdirectory',return_value=str(a)):
            buttons['Browse…'].invoke()
        for p in [a,a/'nested',b,c]:
            entry.insert(0,f'"{p}"');buttons['Add path'].invoke()
        assert box.size()==3
        box.selection_set(2);buttons['Remove'].invoke()
        assert box.size()==2
        buttons['Scan folders'].invoke()
        assert w.roots==[a,b]
        done=[]
        def verify():
            if w.busy:r.after(100,verify);return
            assert len(w.groups)==1 and w.job.count==2
            w.folderbtn.invoke()
            box,entry,buttons=dialog()
            buttons['Clear all'].invoke();buttons['Cancel'].invoke()
            assert w.roots==[a,b]
            w.large.pick.invoke()
            box,entry,buttons=dialog()
            assert not box.size()
            entry.insert(0,str(b));buttons['Scan folders'].invoke()
            w.large.thread.join(timeout=3)
            assert w.large.roots==[b] and w.large.job.count==1 and w.roots==[a,b]
            done.append(True);r.destroy()
        r.after(200,verify);r.after(5000,r.destroy);r.mainloop()
        assert done and not errors,errors
print('PASS browse, paste, remove, cancel, nested paths and separate scan scopes')
