import runpy,tempfile
globals().update({k:v for k,v in runpy.run_path('FileMatch.pyw').items() if not k.startswith('__')})
ctypes.windll.user32.SetProcessDPIAware()
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp).resolve()
    (root/'second').mkdir()
    for ext in ['xlsx','csv','txt','msi','pdf','mp4']:
        for f in [root/f'original.{ext}',root/f'copy.{ext}',root/'second'/f'again.{ext}']:
            f.write_bytes(b'dummy test file '+ext.encode())
    r=tk.Tk()
    r.withdraw()
    w=Window(r)
    w.roots=[root]; w.scanbtn.invoke()
    errors=[]
    completed=False
    r.report_callback_exception=lambda *args:errors.append(args)
    def finish():
        global completed
        if w.busy:
            r.after(100,finish)
            return
        try:
            assert len(w.groups)==6 and not w.marked
            w.scope.current(1)
            w.filter()
            r.update()
            w.shownbtn.invoke()
            assert len(w.marked)==6
            w.kind.set('Spreadsheets')
            w.filter()
            r.update()
            w.shownbtn.invoke()
            assert len(w.marked)==2
            w.allbtn.invoke()
            r.update()
            print(w.chosen['text'], w.kind.get(), w.scope.get())
            assert w.marked=={p for _,ps in w.groups for p in ps[1:]}
            assert len(w.marked)==12 and w.kind.current()==w.scope.current()==0
            assert all(w.list.set(str(i),'Picked')=='2' for i in range(6))
            w.files.selection_set('1')
            r.update()
            new=w.selected()
            w.keep.invoke()
            r.update()
            assert new not in w.marked and len(w.marked)==12
            assert all(ps[0] not in w.marked for _,ps in w.groups)
            prompts=[]
            messagebox.askyesno=lambda title,msg,**kwargs:prompts.append(msg) or False
            w.go.invoke()
            assert len(prompts)==1 and '12 extra copies' in prompts[0] and not w.busy
            w.clearbtn.invoke()
            assert not w.marked and len(list(root.rglob('*.*')))==18
            completed=True
            print('Passed all types and folders, filtered selection, keeper swap, cancel and clear')
        finally:r.destroy()
    r.after(350,finish)
    r.mainloop()
    if errors:raise RuntimeError(errors)
    assert completed,'UI verification did not complete'

