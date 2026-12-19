import runpy,tempfile
globals().update({k:v for k,v in runpy.run_path('FileMatch.pyw').items() if not k.startswith('__')})
ctypes.windll.user32.SetProcessDPIAware()
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp).resolve()
    (root/'a.pdf').write_bytes(b'abc')
    (root/'b.pdf').write_bytes(b'abc')
    r=tk.Tk()
    r.withdraw()
    LargePage.start.__globals__['fixed_drives']=lambda:['C:\\','D:\\']
    def fake(self,roots):
        for i,(name,size) in enumerate([('C:/test.iso',5000000001),('D:/big.mp4',20000000000),('C:/video.mov',1000000000),('D:/a.dat',5000000000),('D:/unknown.zzz',1000000001)]):
            self.files.append(File(Path(name),(1,i,size,1734520000000000000)))
    LargeScan.run=fake
    w=Window(r,large_first=True)
    w.roots=[root]
    errors=[]
    completed=False
    r.report_callback_exception=lambda *args:errors.append(args)
    b=w.large
    def verify():
        assert not w.started and not w.marked
        assert len(b.filtered)==4,b.summary['text']
        assert b.filtered[0].size==20000000000
        b.buttons[5000000000].invoke()
        assert len(b.filtered)==2 and b.filtered[1].size==5000000001
        b.drive.set('C:')
        b.render()
        assert len(b.filtered)==1
        b.tree.selection_set('0')
        b.details()
        assert b.selected().path.name=='test.iso' and 'test.iso' in b.path['text']
        b.kind.set('Videos')
        b.render()
        assert len(b.filtered)==0 and not b.selected()
        b.drive.set('All drives')
        b.buttons[500000000].invoke()
        assert len(b.filtered)==2
        b.sort('Size')
        assert b.filtered[0].size==1000000000
        w.dup_tab.invoke(); w.scanbtn.invoke()
        r.after(500,checkback)
    def checkback():
        global completed
        if w.busy:
            r.after(100,checkback)
            return
        assert w.started and w.groups
        w.allbtn.invoke()
        assert len(w.marked)==1
        w.big_tab.invoke()
        assert len(w.marked)==1 and len(b.filtered)==2 and b.kind.get()=='Videos'
        completed=True
        print('PASS large files: strict thresholds, drive, type, location, sorting, tab switching and isolated selections')
        r.destroy()
    r.after(500,verify)
    r.after(20000,r.destroy)
    r.mainloop()
    if errors:raise RuntimeError(errors)
    assert completed,'UI verification did not complete'

