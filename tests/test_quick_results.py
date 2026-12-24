import runpy,tempfile,hashlib
from pathlib import Path
from unittest.mock import patch

m=runpy.run_path('FileMatch.pyw')
with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
    root=Path(folder).resolve()
    for directory in ('first','second','Windows','node_modules'):
        (root/directory).mkdir()
    for i in range(240):
        data=bytes([i])*(1000+i)
        (root/'first'/f'item{i}.txt').write_bytes(data)
        (root/'second'/f'item{i} copy.txt').write_bytes(data)
    for name in ('Windows','node_modules'):
        (root/name/'data.txt').write_bytes(b'protected')
    quick=m['Scan'](quick=True)
    quick.run([root])
    assert len(quick.groups)==240 and quick.count==480 and quick.skipped==2
    assert all(hashlib.sha256(p.path.read_bytes()).digest()==h for h,ps in quick.groups for p in ps)
    full=m['Scan']();full.run([root])
    assert len(full.groups)==241 and full.count==482
    r=m['tk'].Tk();r.withdraw()
    w=m['Window'](r)
    assert w.welcome.place_info()
    w.job=quick;w.groups=quick.groups;w.resume_results();w.filter();r.update()
    assert len(w.list.get_children())==100 and len(w.visible)==240
    w.next.invoke();r.update()
    assert w.current==100
    w.shownbtn.invoke();assert len(w.marked)==240
    w.next.invoke();r.update()
    assert len(w.list.get_children())==40 and w.list.set('200','Picked')=='1'
    w.search.set('item29 copy');w.filter();r.update()
    assert not w.marked and len(w.visible)==1
    w.select_shown();assert len(w.marked)==1
    calls=[];done=[]
    with patch.dict(w.confirm.__globals__,{'clean_one':lambda h,k,p:calls.append(p)}),patch.object(m['messagebox'],'askyesno',return_value=True),patch.object(m['messagebox'],'showinfo'):
        w.confirm()
        def check():
            if w.busy:r.after(80,check);return
            assert w.job is quick and len(w.groups)==239 and len(calls)==1 and not w.marked
            assert calls[0].path.exists()
            w.landing();w.back_results.invoke();assert not w.welcome.place_info()
            done.append(True);r.destroy()
        r.after(200,check);r.after(5000,r.destroy);r.mainloop()
    assert done
print('PASS concurrent comparisons, Quick scan limits, paging, search and simulated cleanup without rescanning')
