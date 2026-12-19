import runpy,tempfile
globals().update({k:v for k,v in runpy.run_path('FileMatch.pyw').items() if not k.startswith('__')})
ctypes.windll.user32.SetProcessDPIAware()
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp).resolve()
    (root/'second').mkdir()
    a=root/'image.jpg'
    Image.new('RGB',(500,250),'teal').save(a)
    (root/'second'/'other.jpeg').write_bytes(a.read_bytes())
    (root/'copy.jpg').write_bytes(a.read_bytes())
    (root/'different.jpg').write_bytes(a.read_bytes()[:-1]+b'x')
    for n in ('first','second'):(root/(n+'.pdf')).write_bytes(b'%PDF-test')
    r=tk.Tk()
    r.withdraw()
    w=Window(r)
    w.roots=[root]; w.scanbtn.invoke()
    errors=[]
    completed=False
    r.report_callback_exception=lambda *args:errors.append(args)
    def finish():
        if w.busy:
            r.after(100,finish)
            return
        assert len(w.groups)==2 and not w.marked
        w.kind.set('Photos')
        w.filter()
        r.after(850,review)
    def review():
        global completed
        try:
            assert w.thumbnail and w.thumbnail.width()>0,w.pic['text']
            w.shownbtn.invoke()
            assert len(w.marked)==2 and all(category(p)=='Photos' for p in w.marked)
            w.scope.current(1)
            w.filter()
            w.shownbtn.invoke()
            assert len(w.marked)==1
            w.allbtn.invoke()
            assert len(w.marked)==3 and all(ps[0] not in w.marked for _,ps in w.groups)
            w.kind.set('PDFs')
            w.filter()
            r.update()
            assert not w.thumbnail and not w.marked
            completed=True
            print('Combined scan, preview, same-folder, PDF view and bulk selection passed')
        finally:r.destroy()
    r.after(350,finish)
    r.after(20000,r.destroy)
    r.mainloop()
    if errors:raise RuntimeError(errors)
    assert completed,'UI verification did not complete'

