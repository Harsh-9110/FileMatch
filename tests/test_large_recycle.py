import runpy,tempfile
from pathlib import Path

app=runpy.run_path('FileMatch.pyw')
File,signature=app['File'],app['signature']
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp).resolve()
    source=root/'chosen-video.mkv'; source.write_bytes(b'disposable large-file workflow fixture')
    record=File(source,signature(source.stat()))
    actions=[]
    app['recycle_large'](record,action=actions.append)
    assert actions==[source] and source.exists()  # callback records, never deletes
    source.write_bytes(b'changed since scan')
    try:app['recycle_large'](record,action=actions.append)
    except OSError:pass
    else:raise AssertionError('Changed file was accepted')
    for ext in ('.vhdx','.vhd','.vmdk','.qcow2'):
        p=root/('virtual-disk'+ext); p.write_bytes(b'virtual disk fixture')
        try:app['recycle_large'](File(p,signature(p.stat())),action=actions.append)
        except OSError:pass
        else:raise AssertionError('Virtual disk was accepted')
    assert actions==[source]
    tk=app['tk']; r=tk.Tk(); r.withdraw()
    w=app['Window'](r)
    b=w.large
    b.limit=0
    b.entries=[File(source,signature(source.stat())),File(root/'virtual-disk.vhdx',signature((root/'virtual-disk.vhdx').stat()),safe=False)]
    b.render()
    normal=next(str(i) for i,p in enumerate(b.filtered) if p.safe)
    protected=next(str(i) for i,p in enumerate(b.filtered) if not p.safe)
    b.tree.selection_set(protected); b.toggle_one()
    assert not b.marked
    b.tree.selection_set(normal); b.toggle_one()
    assert len(b.marked)==1 and '1 selected' in b.chosen['text']
    prompts=[]
    app['messagebox'].askyesno=lambda title,text,**kwargs:prompts.append(text) or False
    b.confirm()
    assert len(prompts)==1 and 'even if no duplicate exists' in prompts[0] and not b.recycling
    b.kind.set('Disk images'); b.render()
    assert not b.marked  # no selections hidden by a filter
    b.kind.set('All types'); b.render()
    normal=next(str(i) for i,p in enumerate(b.filtered) if p.safe)
    b.tree.selection_set(normal); b.toggle_one()
    app['messagebox'].askyesno=lambda *args,**kwargs:True
    messages=[]
    app['messagebox'].showinfo=lambda *args,**kwargs:messages.append(args)
    calls=[]
    b.confirm.__globals__['recycle_large']=lambda p:calls.append(p.path)
    b.confirm()
    completed=[]
    def finish():
        if b.recycling:r.after(100,finish); return
        assert calls==[source] and not b.marked and source.exists()
        assert len(b.entries)==1 and not b.entries[0].safe
        assert messages
        completed.append(True)
        r.destroy()
    r.after(150,finish); r.after(10000,r.destroy); r.mainloop()
    assert completed
print('PASS large-file selection, protected disks, changed-file rejection, confirmation cancel, filter clearing and confirmed worker flow without deleting real files')
