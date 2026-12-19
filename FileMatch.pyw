"""Local file duplicate finder. Only the review window can request recycling."""
import os, stat, hashlib, ctypes, threading, queue, re
from collections import defaultdict
from pathlib import Path
from dataclasses import dataclass

CATEGORIES={
    'Photos': 'jpg jpeg jpe jfif png webp bmp gif heic heif avif tif tiff dng nef arw cr2 cr3 raf rw2 orf pef srw raw jxl hif nrw mos 3fr',
    'PDFs': 'pdf',
    'Documents': 'doc docx docm dot odt rtf txt ppt pptx pptm odp pps ppsx pages key',
    'Spreadsheets': 'csv xls xlsx xlsm ods numbers tsv',
    'Videos': 'mp4 mov mkv avi mpg mpeg m4v webm wmv 3gp flv vob mts m2ts',
    'Audio': 'mp3 m4a wav flac opus ogg wma aac amr aiff mid',
    'Archives': 'zip rar 7z tar gz bz2 xz tgz iso cbz cbr',
    'Books': 'epub mobi azw azw3 djvu',
    'Installers': 'msi msix apk dmg pkg exe'
}
TYPES={'.'+x:key for key,ext in CATEGORIES.items() for x in ext.split()}
def category(p):
    return TYPES.get(p.path.suffix.lower(),'Other')
IGNORE = set('windows|program files|program files (x86)|programdata|appdata|system volume information|node_modules|venv|__pycache__|codex|cacheclip|recovery|windowsapps|windows.old|rockstar games|site-packages|bower_components'.split('|'))
UNSAFE = 0x441406  # hidden, system, reparse, offline, recall-on-access
HOME = Path.home()
PICS = HOME/'Pictures'
DEFAULT = [p for p in [HOME/'Pictures', HOME/'Desktop', HOME/'Downloads', HOME/'Documents', HOME/'Videos', HOME/'Music'] if p.is_dir()]

def space(n):
    for unit in ('B','KB','MB','GB','TB'):
        if n < 1000 or unit == 'TB':
            return f'{n:,.2f}'.rstrip('0').rstrip('.')+' '+unit
        n /= 1000

def folder_ok(path):
    if not path.is_absolute() or path.drive.startswith('\\') or ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) != 3:
        return False
    for part in (path,*path.parents):
        if part.name and (part.name.lower().startswith(('onedrive','$','.')) or part.lstat().st_file_attributes & UNSAFE):
            return False
    return True

def signature(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)

@dataclass(frozen=True)
class File:
    path: Path
    sig: tuple
    @property
    def size(self):
        return self.sig[2]

LIMITS=(100_000_000,500_000_000,1_000_000_000,2_000_000_000,5_000_000_000,10_000_000_000,20_000_000_000,50_000_000_000)
LARGE_TYPES=TYPES.copy()
for kind,extensions in {
    'Disk images':'iso img vhd vhdx vdi vmdk qcow2 wim esd',
    'Data':'db sqlite sqlite3 mdf ldf sql parquet dat bin pickle pkl pt gguf safetensors onnx h5 npy',
    'Applications':'dll lib pdb pak so jar',
    'Backups':'bak backup old pst ost',
    'Videos':'ts mxf avi flv 3g2'
}.items():
    LARGE_TYPES.update({'.'+ext:kind for ext in extensions.split()})

def large_type(p):
    return LARGE_TYPES.get(p.path.suffix.lower(),'Other')

def fixed_drives():
    mask=ctypes.windll.kernel32.GetLogicalDrives()
    roots=[chr(65+i)+':\\' for i in range(26) if mask & (1<<i)]
    return [d for d in roots if ctypes.windll.kernel32.GetDriveTypeW(d)==3]

class LargeScan:
    # Enumerate metadata only. Never add these records to the duplicate cleanup plan.
    def __init__(self):
        self.files=[]
        self.stop=False
        self.count=self.errors=0
        self.drive=''

    def run(self,roots):
        seen=set()
        skipped={'$recycle.bin','system volume information','recovery','windows','$windows.~bt','$windows.~ws'}
        for root in roots:
            self.drive=os.path.splitdrive(str(root))[0]
            base=os.path.abspath(root)
            pending=[base]
            while pending:
                if self.stop:return
                folder=pending.pop()
                try:
                    with os.scandir(folder) as entries:
                        for e in entries:
                            if self.stop:return
                            try:
                                # Windows caches these attributes during directory enumeration.
                                s=e.stat(follow_symlinks=False)
                                if s.st_file_attributes & 0x441400:continue
                                if stat.S_ISDIR(s.st_mode):
                                    name=e.name.lower()
                                    if (folder==base and name in skipped) or name.startswith('onedrive'):continue
                                    pending.append(e.path)
                                    continue
                                if not stat.S_ISREG(s.st_mode) or s.st_file_attributes & 4:continue
                                self.count+=1
                                if s.st_size<=LIMITS[0]:continue
                                path=Path(e.path)
                                info=path.lstat()
                                if info.st_file_attributes & 0x441404 or info.st_size<=LIMITS[0] or not stat.S_ISREG(info.st_mode):continue
                                key=(info.st_dev,info.st_ino) if info.st_ino else path
                                if key in seen:continue
                                seen.add(key)
                                self.files.append(File(path,signature(info)))
                            except OSError:self.errors+=1
                except OSError:self.errors+=1
        self.files.sort(key=lambda p:p.size,reverse=True)

def current(p):
    if not folder_ok(p.path.parent):
        raise OSError('Folder unavailable')
    s=p.path.lstat()
    if s.st_file_attributes & UNSAFE or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or signature(s)!=p.sig:
        raise OSError('File has changed or is linked')
    return s

def digest(f):
    f.seek(0)
    h=hashlib.sha256()
    for chunk in iter(lambda:f.read(1024*1024),b''):
        h.update(chunk)
    return h.digest()

def equal(f,g):
    f.seek(0)
    g.seek(0)
    while True:
        a=f.read(512*1024)
        if a!=g.read(512*1024): return False
        if not a: return f.tell()>0

def priority(p):
    name=str(p.path).lower()
    rank=0 if HOME/'Documents' in p.path.parents else 2 if HOME/'Downloads' in p.path.parents else 1
    copy=bool(re.search(r'\(\d+\)$|\bcopy\b| - copy',p.path.stem,re.I))
    if category(p)=='Photos':
        rank=0 if PICS in p.path.parents else 1 if HOME/'Pictures' in p.path.parents else 3 if HOME/'Downloads' in p.path.parents else 2
        return (rank,copy,p.sig[3],len(name),name)
    return (copy,rank,len(name),p.sig[3],name)

class Scan:
    def __init__(self):
        self.count=self.skipped=self.links=0
        self.status='Looking for files…'
        self.stop=False
        self.groups=[]
    def run(self,roots):
        sizes=defaultdict(list)
        seen=set()
        pending=list(roots)
        while pending:
            if self.stop:return
            folder=pending.pop()
            if folder in seen:continue
            seen.add(folder)
            try:
                if not folder_ok(folder):
                    self.skipped+=1
                    continue
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if self.stop:return
                        try:
                            name=entry.name.lower()
                            if entry.is_dir(follow_symlinks=False):
                                if name not in IGNORE and not name.startswith(('.','$','onedrive')) and not entry.stat(follow_symlinks=False).st_file_attributes & UNSAFE:
                                    pending.append(Path(entry.path))
                            elif not name.startswith(('~$','.')) and os.path.splitext(name)[1] in TYPES:
                                if name.endswith('.exe') and not any(x.lower().startswith('download') for x in folder.parts):continue
                                p=Path(entry.path)
                                s=p.lstat()
                                if not stat.S_ISREG(s.st_mode) or s.st_size==0 or s.st_file_attributes & UNSAFE:
                                    self.skipped+=1
                                    continue
                                if s.st_nlink!=1:
                                    self.links+=1
                                    continue
                                sizes[s.st_size].append(File(p,signature(s)))
                                self.count+=1
                                if self.count%100==0:self.status=f'Found {self.count:,} files…'
                        except OSError:self.skipped+=1
            except OSError:self.skipped+=1
        candidates=[p for group in sizes.values() if len(group)>1 for p in group]
        hashes=defaultdict(list)
        for i,p in enumerate(candidates,1):
            if self.stop:return
            self.status=f'Checking contents   {i:,} / {len(candidates):,}'
            try:
                current(p)
                with p.path.open('rb') as f:h=digest(f)
                hashes[h].append(p)
            except OSError:self.skipped+=1
        matches=[(h,sorted(ps,key=priority)) for h,ps in hashes.items() if len(ps)>1]
        for i,(h,ps) in enumerate(matches,1):
            if self.stop:return
            self.status=f'Comparing every byte   {i:,} / {len(matches):,} groups'
            verified=[ps[0]]
            try:
                current(ps[0])
                with ps[0].path.open('rb') as f:
                    for p in ps[1:]:
                        if self.stop:return
                        try:
                            current(p)
                            with p.path.open('rb') as g:
                                if p.sig[:2]!=ps[0].sig[:2] and equal(f,g):verified.append(p)
                                else:self.skipped+=1
                        except OSError:self.skipped+=1
            except OSError:
                self.skipped+=1
                continue
            if len(verified)>1:self.groups.append((h,verified))
        self.groups.sort(key=lambda x:x[1][0].size*(len(x[1])-1),reverse=True)
# Ask the Windows shell to recycle one file. No unlink/delete fallback.
from ctypes import c_void_p as Ptr, c_uint as UInt, c_long as HR, byref, WINFUNCTYPE
from uuid import UUID

def guid(value):
    return (ctypes.c_byte*16).from_buffer_copy(UUID(value).bytes_le)

def check(code):
    if code < 0:raise OSError('Windows shell error 0x%08X' % (code & 0xffffffff))

def method(obj,index,*types):
    table=ctypes.cast(obj,ctypes.POINTER(ctypes.POINTER(Ptr))).contents
    return WINFUNCTYPE(HR,Ptr,*types)(table[index])

# A shell callback checks recycling was requested and that Windows created
# a new Recycle Bin item. Keep all COM callbacks alive until release.
class RecycleGuard:
    def __init__(self):
        self.confirmed=False
        self.refs=1
        def query(this,iid,out):
            if ctypes.string_at(iid,16) in (bytes(guid('00000000-0000-0000-c000-000000000046')),bytes(guid('04b0f1a7-9490-44bc-96e1-4296a31252e2'))):
                out[0]=this
                return self.ref(1) and 0
            out[0]=None
            return -2147467262
        def pre(this,flags,item):
            return 0 if flags & 0x80 else -2147467259
        def post(this,flags,item,hr,new):
            self.confirmed=bool(hr>=0 and new)
            return 0
        def ok(*args):return 0
        self.calls=[WINFUNCTYPE(HR,Ptr,Ptr,ctypes.POINTER(Ptr))(query),
                    WINFUNCTYPE(UInt,Ptr)(lambda obj:self.ref(1)),
                    WINFUNCTYPE(UInt,Ptr)(lambda obj:self.ref(-1))]
        for i,n in enumerate([0,1,3,5,4,6,4,6,2,4,3,7,2,0,0,0],3):
            if i==11:cb=WINFUNCTYPE(HR,Ptr,UInt,Ptr)(pre)
            elif i==12:cb=WINFUNCTYPE(HR,Ptr,UInt,Ptr,HR,Ptr)(post)
            else:cb=WINFUNCTYPE(HR,Ptr,*([Ptr]*n))(ok)
            self.calls.append(cb)
        self.table=(Ptr*len(self.calls))(*(ctypes.cast(c,Ptr) for c in self.calls))
        self.ptr=ctypes.pointer(ctypes.cast(self.table,Ptr))
    def ref(self,n):
        self.refs+=n
        return self.refs


def recycle(path):
    guard=RecycleGuard()
    ole=ctypes.windll.ole32
    shell=ctypes.windll.shell32
    op,item=Ptr(),Ptr()
    check(ole.CoInitializeEx(None,2))
    try:
        check(ole.CoCreateInstance(guid('3ad05575-8857-4850-9277-11b85bdb8e09'),None,1,
             guid('947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8'),byref(op)))
        check(shell.SHCreateItemFromParsingName(str(path),None,
             guid('43826d1e-e718-42ee-bc55-a1e261c37bfe'),byref(item)))
        # RECYCLEONDELETE, ADDUNDORECORD, EARLYFAILURE, NOERRORUI, WANTNUKEWARNING,
        # NOCONFIRMATION, SILENT and ALLOWUNDO. Never retry as a permanent delete.
        check(method(op,5,UInt)(op,0x20000000|0x80000|0x100000|0x400|0x4000|0x10|4|0x40))
        check(method(op,18,Ptr,Ptr)(op,item,guard.ptr))
        check(method(op,21)(op))
        aborted=ctypes.c_int()
        check(method(op,22,Ptr)(op,byref(aborted)))
        if not guard.confirmed or aborted.value or path.exists():raise OSError('Windows declined to recycle this file')
    finally:
        for obj in (item,op):
            if obj:method(obj,2)(obj)
        ole.CoUninitialize()

def clean_one(h,keep,extra,action=recycle):
    if keep.path==extra.path or keep.sig[:2]==extra.sig[:2] or keep.size!=extra.size:
        raise OSError('No independent original')
    current(keep)
    if current(extra).st_file_attributes & 1:raise OSError('Read-only file')
    # Windows keeps this reference open without delete sharing during recycling.
    with keep.path.open('rb') as original:
        with extra.path.open('rb') as copy:
            if signature(os.fstat(original.fileno()))!=keep.sig or signature(os.fstat(copy.fileno()))!=extra.sig:
                raise OSError('File replaced')
            if digest(original)!=h or not equal(original,copy):
                raise OSError('Content changed')
        current(keep)
        current(extra)
        try:
            action(extra.path)
        except Exception:
            if not extra.path.exists():
                import shutil
                original.seek(0)
                with extra.path.open('xb') as restored:
                    shutil.copyfileobj(original,restored)
                os.utime(extra.path,ns=(extra.sig[3],extra.sig[3]))
            raise



import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from PIL import Image,ImageOps,ImageTk

from datetime import datetime

NAVY='#142b40'
TEAL='#086b60'
MUTED='#52677b'
BG='#f1f5f7'
WHITE='#ffffff'
SCOPES=['All folders','Same folder']+[d[:2]+' drive' for d in fixed_drives()]
KINDS=['All types',*CATEGORIES]
FONT='Segoe UI'

def label(parent,text,size=10,color=NAVY,bold=False,**kw):
    return tk.Label(parent,text=text,bg=parent['bg'],fg=color,font=(FONT,size,'bold' if bold else 'normal'),**kw)
def button(parent,text,cmd,bg=WHITE,fg=NAVY):
    return tk.Button(parent,text=text,command=cmd,bg=bg,fg=fg,activebackground='#cee6e3',activeforeground=NAVY,
                     padx=12,pady=6,bd=0,font=(FONT,10,'bold'),cursor='hand2',disabledforeground='#96abb1')

class LargePage:
    def __init__(self,owner,bar):
        self.owner=owner
        self.panel=tk.Frame(owner.r,bg=BG,padx=18,pady=12)
        self.actions=tk.Frame(bar,bg=NAVY)
        self.refresh=button(self.actions,'Scan drives',self.start,TEAL,WHITE)
        self.refresh.pack(side='right')
        self.job=None
        self.entries=[]
        self.filtered=[]
        self.sort_col='Size'
        self.desc=True
        self.limit=LIMITS[2]
        self.bar=tk.Frame(self.panel,bg=BG)
        self.bar.pack(fill='x',pady=(0,10))
        self.status=label(self.bar,'',10,MUTED)
        self.status.pack(side='right')
        label(self.bar,'Files larger than',12,NAVY,True).pack(side='left')
        self.buttons={}
        choices=tk.Frame(self.panel,bg=BG)
        choices.pack(fill='x')
        for i,n in enumerate(LIMITS):
            choices.columnconfigure(i,weight=1,uniform='size')
            b=button(choices,space(n),lambda value=n:self.choose(value))
            b.config(padx=2,pady=5)
            b.grid(row=0,column=i,sticky='ew',padx=(0,6 if i!=len(LIMITS)-1 else 0))
            self.buttons[n]=b
        line=tk.Frame(self.panel,bg=BG)
        line.pack(fill='x',pady=12)
        self.drive=ttk.Combobox(line,values=['All drives'],state='readonly',width=12,font=(FONT,10))
        self.kind=ttk.Combobox(line,values=['All types',*sorted(set(LARGE_TYPES.values())|{'Other'})],state='readonly',width=17,font=(FONT,10))
        for box in (self.drive,self.kind):
            box.current(0)
            box.pack(side='left',padx=(0,10))
            box.bind('<<ComboboxSelected>>',lambda e:self.render())
        self.summary=label(line,'',11,TEAL,True)
        self.summary.pack(side='left',padx=3)
        self.open_btn=button(line,'Open folder',self.explore,TEAL,WHITE)
        self.open_btn.pack(side='right')
        self.copy_btn=button(line,'Copy path',self.copy)
        self.copy_btn.pack(side='right',padx=8)
        self.path=label(self.panel,'',10,NAVY,anchor='w',justify='left')
        self.path.pack(side='bottom',fill='x',pady=(6,0))
        self.path.bind('<Configure>',lambda e:self.path.config(wraplength=max(e.width-12,100)))
        label(self.panel,'Read-only list of file sizes. Windows, system files, OneDrive, links and inaccessible locations are excluded.',9,MUTED,anchor='w').pack(side='bottom',fill='x',pady=(8,0))
        table=tk.Frame(self.panel,bg=WHITE)
        table.pack(fill='both',expand=True)
        self.keys={'Size':lambda p:p.size,'File name':lambda p:p.path.name.lower(),'Type':large_type,
                   'Drive':lambda p:p.path.drive,'Modified':lambda p:p.sig[3],'Folder':lambda p:str(p.path.parent).lower()}
        self.tree=owner.table(table,list(zip(self.keys,[112,285,145,82,145,320])),True)
        for col in self.keys:
            self.tree.heading(col,command=lambda c=col:self.sort(c))
        self.tree.bind('<<TreeviewSelect>>',lambda e:self.details())
        self.tree.bind('<Double-1>',lambda e:self.explore() if self.tree.identify_row(e.y) else None)
        self.tree.bind('<Return>',lambda e:self.explore())
        self.tree.bind('<Control-c>',lambda e:self.copy())
        self.render()

    def start(self):
        roots=fixed_drives()
        old=self.drive.get()
        self.drive.configure(values=['All drives']+[d[:2] for d in roots])
        if old not in self.drive['values']:self.drive.current(0)
        self.job=LargeScan()
        self.entries=[]
        self.failure=''
        self.render()
        self.refresh.config(text='Stop scan',command=self.stop,state='normal')
        self.status.config(text='Checking local drives…')
        def worker():
            try:self.job.run(roots[::-1])
            except Exception as err:self.failure=str(err)
        self.thread=threading.Thread(target=worker,daemon=True)
        self.thread.start()
        self.panel.after(250,self.poll)

    def stop(self):
        self.job.stop=True
        self.refresh.config(state='disabled')

    def poll(self):
        running=self.thread.is_alive()
        if len(self.entries)!=len(self.job.files) or not running:
            self.entries=list(self.job.files)
            self.render()
        if running:
            self.status.config(text=f'Checking {self.job.drive}   •   {self.job.count:,} files scanned')
            self.panel.after(800,self.poll)
        else:
            state='Partial scan' if self.job.stop or self.failure else 'Scan complete'
            self.status.config(text=f'{state}   •   {self.job.count:,} files checked   •   {self.job.errors:,} unavailable')
            self.refresh.config(text='Scan drives again',command=self.start,state='normal')
            if self.failure:messagebox.showerror('Drive scan stopped',self.failure,parent=self.owner.r)

    def choose(self,value):
        self.limit=value
        self.render()

    def sort(self,col):
        self.desc=not self.desc if col==self.sort_col else col in ('Size','Modified')
        self.sort_col=col
        self.render()

    def selected(self):
        selection=self.tree.selection()
        return self.filtered[int(selection[0])] if selection else None

    def render(self):
        old=self.selected()
        scroll=self.tree.yview()[0] if self.tree.get_children() else 0
        drive,kind=self.drive.get(),self.kind.get()
        subset=[p for p in self.entries if (drive=='All drives' or drive==p.path.drive) and (kind=='All types' or large_type(p)==kind)]
        for n,b in self.buttons.items():
            count=sum(p.size>n for p in subset)
            b.config(text=f'{space(n)}\n{count:,} '+('file' if count==1 else 'files'),
                     bg=TEAL if n==self.limit else WHITE,fg=WHITE if n==self.limit else NAVY)
        self.tree.delete(*self.tree.get_children())
        self.filtered=sorted((p for p in subset if p.size>self.limit),key=self.keys[self.sort_col],reverse=self.desc)
        self.summary.config(text=f'{len(self.filtered):,} files   •   {space(sum(p.size for p in self.filtered))} total')
        for col in self.keys:
            self.tree.heading(col,text=col+((' ▼' if self.desc else ' ▲') if col==self.sort_col else ''))
        for i,p in enumerate(self.filtered):
            try:date=datetime.fromtimestamp(p.sig[3]/1e9).strftime('%d %b %Y')
            except (OSError,OverflowError,ValueError):date='—'
            self.tree.insert('','end',iid=str(i),values=(space(p.size),p.path.name,large_type(p),p.path.drive,date,str(p.path.parent)))
            if p==old:self.tree.selection_set(str(i))
        if self.tree.selection():self.tree.yview_moveto(scroll)
        self.details()

    def details(self):
        p=self.selected()
        for btn in (self.open_btn,self.copy_btn):btn.config(state='normal' if p else 'disabled')
        self.path.config(text=str(p.path) if p else 'Select a file to see its full path. Double-click to locate it in Explorer.' if self.filtered else 'No files match these filters yet.')

    def copy(self):
        p=self.selected()
        if p:
            self.panel.clipboard_clear()
            self.panel.clipboard_append(str(p.path))

    def explore(self):
        import subprocess
        p=self.selected()
        if not p:return
        try:
            if not p.path.is_file():raise OSError('File no longer available. Scan drives again to refresh the list.')
            subprocess.Popen([str(Path(os.environ['SystemRoot'])/'explorer.exe'),'/select,',str(p.path)])
        except OSError as e:messagebox.showerror('Open folder',str(e),parent=self.owner.r)

class Window:
    def __init__(self,r,large_first=False):
        self.r=r
        r.title('FileMatch  |  Duplicates and large files')
        r.configure(bg=BG)
        r.geometry(f'{min(1280,r.winfo_screenwidth()-50)}x{min(820,r.winfo_screenheight()-90)}')
        r.minsize(1000,590)
        self.events=queue.Queue()
        self.busy=None
        self.groups=[]
        self.marked=set()
        self.roots=DEFAULT
        self.current=None
        self.visible=[]
        self.preview_id=0
        self.thumbnail=None
        self.previews=queue.Queue()
        r.protocol('WM_DELETE_WINDOW',self.close)
        style=ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview',font=(FONT,10),rowheight=34,background=WHITE,fieldbackground=WHITE,borderwidth=0,foreground=NAVY)
        style.configure('Treeview.Heading',font=(FONT,9,'bold'),background='#e4edf0',foreground=NAVY,relief='flat')
        style.map('Treeview',background=[('selected','#c7e9e1')],foreground=[('selected',NAVY)])
        label(r,'by Harsh Trivedi',9,MUTED,anchor='e',padx=18,pady=4).pack(side='bottom',fill='x')
        top=tk.Frame(r,bg=NAVY,padx=18,pady=12)
        top.pack(fill='x')
        label(top,'FileMatch',17,WHITE,True).pack(side='left')
        self.dup_tab=button(top,'Duplicates',lambda:self.switch(False))
        self.dup_tab.pack(side='left',padx=(25,6))
        self.big_tab=button(top,'Large files',lambda:self.switch(True))
        self.big_tab.pack(side='left')
        button(top,'About',self.about,NAVY,WHITE).pack(side='left',padx=6)
        self.dup_actions=tk.Frame(top,bg=NAVY)
        self.scanbtn=button(self.dup_actions,'Scan again',self.scan,TEAL,WHITE)
        self.scanbtn.pack(side='right')
        self.folderbtn=button(self.dup_actions,'Choose folders',self.folders)
        self.folderbtn.pack(side='right',padx=10)
        self.large=LargePage(self,top)
        self.duplicate_panel=tk.Frame(self.r,bg=BG)
        r=self.duplicate_panel
        self.status=label(r,'',12,NAVY,True,anchor='w')
        self.status.pack(fill='x',padx=18,pady=(12,4))
        row=tk.Frame(r,bg=BG)
        row.pack(fill='x',padx=18,pady=(4,10))
        self.kind=ttk.Combobox(row,values=KINDS,state='readonly',width=14,font=(FONT,10))
        self.kind.current(0)
        self.kind.pack(side='left')
        self.kind.bind('<<ComboboxSelected>>',lambda e:self.filter())
        self.scope=ttk.Combobox(row,values=SCOPES,state='readonly',width=14,font=(FONT,10))
        self.scope.current(0)
        self.scope.pack(side='left',padx=10)
        self.scope.bind('<<ComboboxSelected>>',lambda e:self.filter())
        self.totals=label(row,'',10,TEAL,True)
        self.totals.pack(side='left',padx=4)
        self.allbtn=button(row,'Select all extras',self.select_all,TEAL,WHITE)
        self.allbtn.pack(side='right')
        self.shownbtn=button(row,'Select shown',self.select_shown)
        self.shownbtn.pack(side='right',padx=(8,0))
        self.clearbtn=button(row,'Clear',self.clear)
        self.clearbtn.pack(side='right',padx=8)
        foot=tk.Frame(r,bg=WHITE,padx=18,pady=12)
        foot.pack(side='bottom',fill='x')
        self.go=button(foot,'Move to Recycle Bin',self.confirm,'#a53530',WHITE)
        self.go.pack(side='right')
        self.chosen=label(foot,'',11,NAVY,True)
        self.chosen.pack(side='left')
        label(foot,'One copy stays in every group.',10,MUTED).pack(side='left',padx=20)
        self.note=label(r,'',9,MUTED,anchor='w')
        self.note.pack(side='bottom',fill='x',padx=18,pady=8)
        body=tk.Frame(r,bg=BG)
        body.pack(fill='both',expand=True,padx=18)
        left=tk.Frame(body,bg=WHITE,width=395)
        left.pack(side='left',fill='y',padx=(0,12))
        left.pack_propagate(False)
        self.list=self.table(left,[('Type',91),('Extras',78),('Extra size',122),('Picked',80)])
        self.list.bind('<<TreeviewSelect>>',self.pick_group)
        right=tk.Frame(body,bg=WHITE,padx=12,pady=10)
        right.pack(side='left',fill='both',expand=True)
        self.pic=label(right,'',12,NAVY,True,justify='left',anchor='w',padx=12)
        self.pic.bind('<Configure>',lambda e:self.pic.config(wraplength=max(100,e.width-35-(240 if self.thumbnail else 0))))
        self.pic.place(relx=0,rely=0,relwidth=1,relheight=.30)
        controls=tk.Frame(right,bg=WHITE)
        controls.place(relx=0,rely=.31,relwidth=1,height=36)
        self.toggle=button(controls,'Select copy',self.toggle_one,TEAL,WHITE)
        self.keep=button(controls,'Keep this one',self.prefer,BG)
        self.show=button(controls,'Open folder',self.explore,BG)
        for b in (self.toggle,self.keep,self.show):b.pack(side='left',padx=(0,8))
        self.path=label(right,'',9,MUTED,anchor='w',justify='left')
        self.path.place(relx=0,rely=1,relwidth=1,y=-45,height=45)
        self.path.bind('<Configure>',lambda e:self.path.configure(wraplength=max(1,e.width-8)))
        holder=tk.Frame(right,bg=WHITE)
        holder.place(relx=0,rely=.31,y=44,relwidth=1,relheight=.69,height=-90)
        self.files=self.table(holder,[('Action',103),('File name',235),('Modified',118),('Folder',270)],True)
        self.files.tag_configure('saved',foreground=TEAL,font=(FONT,10,'bold'))
        self.files.tag_configure('picked',foreground='#a53530')
        self.files.bind('<<TreeviewSelect>>',lambda e:self.details())
        self.files.bind('<space>',lambda e:self.toggle_one())
        self.files.bind('<ButtonRelease-1>',self.click)
        self.started=False
        self.switch(large_first)
        self.r.after(120,self.poll)

    def about(self):
        dialog=tk.Toplevel(self.r)
        dialog.title('About FileMatch')
        dialog.geometry('700x470')
        dialog.transient(self.r)
        dialog.configure(bg=BG,padx=16,pady=14)
        label(dialog,'FileMatch 1.0.1   /   Windows x64',14,NAVY,True).pack(anchor='w')
        label(dialog,'by Harsh Trivedi',10,MUTED).pack(anchor='w',pady=(4,0))
        label(dialog,'Runs locally. Review the paths before moving copies to the Recycle Bin.',10,MUTED).pack(anchor='w',pady=(4,12))
        from tkinter.scrolledtext import ScrolledText
        txt=ScrolledText(dialog,wrap='word',bg=WHITE,fg=NAVY,font=(FONT,10),bd=0,padx=12,pady=12)
        txt.pack(fill='both',expand=True)
        notices=Path(__file__).resolve().with_name('NOTICES.txt')
        if notices.is_file():txt.insert('1.0',notices.read_text(encoding='utf-8'))
        else:txt.insert('1.0','FileMatch uses Python, Tcl/Tk and Pillow. See the bundled component licenses.')
        txt.configure(state='disabled')

    def switch(self,large):
        if self.busy=='clean':return
        for tab,active in ((self.dup_tab,not large),(self.big_tab,large)):
            tab.configure(bg=TEAL if active else '#2d475e',fg=WHITE)
        if large:
            self.dup_actions.pack_forget()
            self.duplicate_panel.pack_forget()
            self.large.actions.pack(side='right')
            self.large.panel.pack(fill='both',expand=True)
            if self.large.job is None:self.large.start()
        else:
            self.large.actions.pack_forget()
            self.large.panel.pack_forget()
            self.dup_actions.pack(side='right')
            self.duplicate_panel.pack(fill='both',expand=True)
            if not self.started:
                self.started=True
                self.status.config(text='Find exact duplicates in your personal folders')
                self.pic.config(text='Choose folders to review the search locations, or click Scan to use the defaults.')
                self.note.config(text='Default locations include Pictures, Documents, Downloads, Desktop, Videos and Music where available. No files are selected automatically.')
                self.scanbtn.config(text='Scan')
                self.update_count()
                self.details()
                if not self.roots:self.scanbtn.config(command=self.folders)

    def table(self,parent,columns,wide=False):
        t=ttk.Treeview(parent,columns=[x for x,_ in columns],show='headings',selectmode='browse',height=3)
        for col,w in columns:
            t.heading(col,text=col,anchor='w')
            t.column(col,width=w,minwidth=42,stretch=wide and col in ('File name','Folder'))
        scroll=ttk.Scrollbar(parent,orient='vertical',command=t.yview)
        t.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y')
        t.pack(side='left',fill='both',expand=True)
        return t

    def folders(self):
        win=tk.Toplevel(self.r)
        win.title('Scan folders')
        win.configure(bg=BG,padx=15,pady=15)
        win.transient(self.r)
        win.grab_set()
        label(win,'Search these folders and their subfolders',12,NAVY,True).pack(anchor='w')
        box=tk.Listbox(win,width=65,height=10,font=(FONT,10),bd=0,selectmode='extended')
        box.pack(pady=12)
        if self.roots:box.insert('end',*map(str,self.roots))
        label(win,'Scans local photos, documents, video, audio, books, archives and installers.',9,MUTED).pack(anchor='w',pady=(0,12))
        label(win,'Skips hidden files, OneDrive, links and common app folders. EXE files are checked only in downloads.',9,MUTED).pack(anchor='w',pady=(0,12))
        def add():
            d=filedialog.askdirectory(parent=win)
            if d and str(Path(d)) not in box.get(0,'end'):box.insert('end',str(Path(d)))
        def remove():
            for i in reversed(box.curselection()):box.delete(i)
        def reset():
            box.delete(0,'end')
            if DEFAULT:box.insert('end',*map(str,DEFAULT))
        def apply():
            if not box.size():return messagebox.showinfo('Scan folders','Add at least one local folder.',parent=win)
            self.roots=list(map(Path,box.get(0,'end')))
            win.destroy()
            self.scan()
        for name,fn in [('Add folder',add),('Remove',remove),('Defaults',reset)]:
            button(win,name,fn).pack(side='left',padx=(0,8))
        button(win,'Scan now',apply,TEAL,WHITE).pack(side='right')

    def lock(self,mode):
        self.busy=mode
        self.big_tab.config(state='disabled' if mode=='clean' else 'normal')
        for b in (self.folderbtn,self.allbtn,self.clearbtn):b.configure(state='disabled' if mode else 'normal')
        self.kind.configure(state='disabled' if mode else 'readonly')
        self.scope.configure(state='disabled' if mode else 'readonly')
        self.scanbtn.configure(text='Stop' if mode else 'Scan again',command=self.stop if mode else self.scan,state='normal')
        self.update_count()
        self.details()

    def close(self):
        if self.busy=='clean':
            self.stop()
            return
        if self.large.job:self.large.job.stop=True
        self.r.destroy()

    def stop(self):
        self.job.stop=True
        self.scanbtn.config(state='disabled')
        self.status.config(text='Stopping after the current file…')

    def scan(self):
        self.groups=[]
        if not self.roots:return self.folders()
        self.job=Scan()
        self.filter()
        self.lock('scan')
        self.note.config(text='Comparing file size, SHA-256 and every byte. All checks run on this computer.')
        self.status.config(text='Looking for files…')
        def work():
            try:
                self.job.run(self.roots)
                self.events.put(('scan',None))
            except Exception as e:self.events.put(('error',str(e)))
        threading.Thread(target=work,daemon=True).start()

    def poll(self):
        while not self.previews.empty():
            key,im=self.previews.get_nowait()
            if key!=self.preview_id:continue
            if im is None:
                self.pic.config(text=self.caption+'\nPreview unavailable. Use Open folder.')
            else:
                self.thumbnail=ImageTk.PhotoImage(im,master=self.r)
                self.pic.config(image=self.thumbnail,compound='left',text=self.caption,
                                wraplength=max(100,self.pic.winfo_width()-im.width-50))
        if self.busy and not self.job.stop:self.status.config(text=self.job.status)
        try:kind,data=self.events.get_nowait()
        except queue.Empty:pass
        else:
            self.lock(None)
            if kind=='scan':
                if self.job.stop:
                    self.status.config(text='Scan stopped. No files moved.')
                    self.note.config(text='Use Scan again to start over.')
                else:
                    self.groups=self.job.groups
                    extras=[p for h,ps in self.groups for p in ps[1:]]
                    self.status.config(text=f'{self.job.count:,} files checked     •     {len(self.groups):,} groups     •     {len(extras):,} extra copies     •     {space(sum(p.size for p in extras))} total')
                    self.note.config(text=f'Select all extras includes every scanned type and folder. Select shown uses your filters. Changing filters clears the selection.   Skipped: {self.job.skipped+self.job.links}')
                    self.filter()
            elif kind=='clean':
                count,problem=data
                text=f'{count:,} copies moved to the Recycle Bin.'
                if problem:text+='\nStopped safely. Please review this file before retrying.\n'+problem
                elif self.job.stop:text+='\nStopped at your request.'
                text+='\n\nReview the Recycle Bin before emptying it to free disk space.'
                messagebox.showinfo('FileMatch',text,parent=self.r)
                self.scan()
            else:messagebox.showerror('Scan failed',data,parent=self.r)
        self.r.after(120,self.poll)

    def allowed(self,keeper,p):
        if self.kind.current() and category(p)!=self.kind.get():return False
        scope=self.scope.current()
        if scope==1:return keeper.path.parent==p.path.parent
        if scope>=2:return p.path.drive.upper()==self.scope.get()[:2]
        return True

    def filter(self,focus=None):
        self.preview_id+=1
        self.thumbnail=None
        self.marked.clear()
        self.current=None
        self.visible=[]
        self.list.delete(*self.list.get_children())
        self.files.delete(*self.files.get_children())
        for i,(h,ps) in enumerate(self.groups):
            eligible=[p for p in ps[1:] if self.allowed(ps[0],p)]
            if not eligible:continue
            self.visible.append((i,eligible))
            self.list.insert('','end',iid=str(i),values=(eligible[0].path.suffix[1:].upper(),len(eligible),space(len(eligible)*ps[0].size),'–'))
        self.totals.config(text=f'{sum(len(a) for _,a in self.visible):,} extras  /  {space(sum(len(a)*a[0].size for _,a in self.visible))}')
        self.pic.configure(image='',text='No matches in this view. Try All types or All folders.' if self.groups else 'No duplicate groups to display.')
        self.path.configure(text='')
        if self.visible:
            key=str(focus) if focus is not None and self.list.exists(str(focus)) else str(self.visible[0][0])
            self.list.selection_set(key)
            self.list.see(key)
        self.update_count()
        self.details()

    def pick_group(self,event=None):
        if not self.list.selection():return
        self.current=int(self.list.selection()[0])
        ps=self.groups[self.current][1]
        self.files.delete(*self.files.get_children())
        for j,p in enumerate(ps):
            self.files.insert('','end',iid=str(j))
        self.rows()
        self.files.selection_set('0')
        p=ps[0]
        self.preview_id+=1
        self.thumbnail=None
        self.caption=f'{p.path.name[:64]}\n\n{category(p)}   •   {space(p.size)} per file   •   {len(ps)} identical files'
        self.pic.configure(image='',text=self.caption,wraplength=max(100,self.pic.winfo_width()-35))
        if category(p)=='Photos':
            key=self.preview_id
            self.r.after(80,lambda:self.load_preview(key,p))

    def load_preview(self,key,p):
        if key!=self.preview_id:return
        size=(min(225,max(90,self.pic.winfo_width()//3)),max(80,self.pic.winfo_height()-8))
        results=self.previews
        def decode():
            try:
                current(p)
                with Image.open(p.path,formats=['JPEG','PNG','WEBP','BMP','GIF','TIFF','AVIF']) as im:
                    if im.width*im.height>80000000:raise ValueError('Large preview')
                    im.thumbnail(size)
                    image=ImageOps.exif_transpose(im).convert('RGB')
            except Exception:image=None
            results.put((key,image))
        threading.Thread(target=decode,daemon=True).start()

    def rows(self):
        if self.current is None:return
        ps=self.groups[self.current][1]
        for j,p in enumerate(ps):
            tag='saved' if not j else 'picked' if p in self.marked else ''
            action='Keep' if not j else 'Outside' if not self.allowed(ps[0],p) else '☑  Bin' if p in self.marked else '☐  Extra'
            date=datetime.fromtimestamp(p.sig[3]/1e9).strftime('%d %b %Y')
            self.files.item(str(j),values=(action,p.path.name,date,str(p.path.parent)),tags=(tag,))
        self.details()

    def selected(self):
        if self.current is not None and self.files.selection():
            return self.groups[self.current][1][int(self.files.selection()[0])]

    def details(self):
        p=self.selected()
        active=p and not self.busy
        allowed=active and p!=self.groups[self.current][1][0] and self.allowed(self.groups[self.current][1][0],p)
        self.toggle.configure(state='normal' if allowed else 'disabled',text='Unselect copy' if p in self.marked else 'Select copy')
        self.keep.configure(state='normal' if active and p!=self.groups[self.current][1][0] else 'disabled')
        self.show.configure(state='normal' if active else 'disabled')
        self.path.config(text=str(p.path) if p else '')

    def click(self,e):
        if self.files.identify_column(e.x)=='#1' and self.files.identify_row(e.y):self.toggle_one()

    def toggle_one(self):
        if self.busy:return
        p=self.selected()
        if not p:return
        keeper=self.groups[self.current][1][0]
        if p==keeper or not self.allowed(keeper,p):return
        self.marked.symmetric_difference_update({p})
        self.update_count()
        self.rows()

    def prefer(self):
        p=self.selected()
        if self.busy or not p:return
        ps=self.groups[self.current][1]
        old=ps[0]
        swap=p in self.marked
        ps.remove(p)
        ps.insert(0,p)
        marked=self.marked.difference([p])
        if swap:marked.add(old)
        marked.intersection_update(q for _,group in self.groups for q in group[1:] if self.allowed(group[0],q))
        self.filter(self.current)
        self.marked=marked
        self.update_count()

    def explore(self):
        import subprocess
        p=self.selected()
        if p:subprocess.Popen([str(Path(os.environ['SystemRoot'])/'explorer.exe'),'/select,',str(p.path)])

    def select_all(self):
        if self.busy:return
        if self.kind.current()!=0 or self.scope.current()!=0:
            self.kind.current(0)
            self.scope.current(0)
            self.filter(self.current)
        self.select_shown()

    def select_shown(self):
        if self.busy:return
        self.marked={p for _,ps in self.visible for p in ps}
        self.update_count()
        self.rows()

    def clear(self):
        self.marked.clear()
        self.update_count()
        self.rows()

    def update_count(self):
        for i,ps in self.visible:
            n=sum(p in self.marked for p in ps)
            self.list.set(str(i),'Picked',str(n) if n else '–')
        self.chosen.config(text=f'{len(self.marked):,} selected   •   {space(sum(p.size for p in self.marked))}')
        self.allbtn.config(state='normal' if not self.busy and self.groups else 'disabled')
        self.shownbtn.config(state='normal' if not self.busy and self.visible else 'disabled')
        self.go.config(state='normal' if self.marked and not self.busy else 'disabled')

    def confirm(self):
        if self.busy or not self.marked:return
        plan=[(h,ps[0],p) for h,ps in self.groups for p in ps[1:] if p in self.marked and self.allowed(ps[0],p)]
        if not plan or len(plan)!=len(self.marked):return
        total=space(sum(p.size for _,_,p in plan))
        prompt=f'Move {len(plan):,} extra copies ({total}) to the Windows Recycle Bin?\n\nView: {self.kind.get()} • {self.scope.get()}\nOne verified copy will stay in each group. Moving files can affect backups, projects or synced folders.\n\nReview the selected paths first. Continue?'
        if not messagebox.askyesno('Review your selection',prompt,default='no',icon='warning',parent=self.r):return
        self.job=Scan()
        self.lock('clean')
        self.note.config(text='Rechecking each pair before moving the selected copy. Stop leaves completed moves in the Recycle Bin.')
        def work():
            done=0
            error=''
            for h,k,p in plan:
                if self.job.stop:break
                self.job.status=f'Rechecking and recycling   {done+1:,} / {len(plan):,}'
                try:clean_one(h,k,p)
                except Exception as e:
                    error=f'{p.path}\n{e}'
                    break
                done+=1
            self.events.put(('clean',(done,error)))
        threading.Thread(target=work,daemon=False).start()

if __name__=='__main__':
    ctypes.windll.user32.SetProcessDPIAware()
    app=tk.Tk()
    import sys
    Window(app,large_first='--large' in sys.argv)
    app.mainloop()

