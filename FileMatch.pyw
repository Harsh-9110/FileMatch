"""Local file duplicate finder. Only the review window can request recycling."""
import time, os, stat, hashlib, ctypes, threading, queue, re
from collections import defaultdict
from pathlib import Path
from dataclasses import dataclass

CATEGORIES={
    'Photos': 'jpg jpeg jpe jfif png webp bmp gif heic heif avif tif tiff dng nef arw cr2 cr3 raf rw2 orf pef srw raw jxl hif nrw mos 3fr',
    'PDFs': 'pdf',
    'Documents': 'doc docx docm dot odt rtf txt ppt pptx pptm odp pps ppsx pages key',
    'Spreadsheets': 'csv xls xlsx xlsm ods numbers tsv',
    'Videos': 'mp4 mov mkv avi mpg mpeg mpe m4v webm wmv 3gp 3g2 flv vob mts m2ts ts mxf m2v ogv qt divx',
    'Audio': 'mp3 m4a wav flac opus ogg wma aac amr aiff mid',
    'Archives': 'zip rar 7z tar gz bz2 xz tgz iso cbz cbr',
    'Books': 'epub mobi azw azw3 djvu',
    'Installers': 'msi msix apk dmg pkg exe'
}
TYPES={'.'+x:key for key,ext in CATEGORIES.items() for x in ext.split()}
def category(p):
    return TYPES.get(p.path.suffix.lower(),'Other')
IGNORE = set('windows|program files|program files (x86)|programdata|appdata|system volume information|node_modules|venv|__pycache__|recovery|windowsapps|windows.old|rockstar games|site-packages|bower_components'.split('|'))
UNSAFE = 0x441406  # hidden, system, reparse, offline, recall-on-access
SCAN_UNSAFE = 0x441400  # Links and cloud placeholders; hidden/system files may be read.
VIRTUAL_DISKS={'.vhd','.vhdx','.vdi','.vmdk','.qcow','.qcow2'}
IGNORE.update({'boot','efi','system32','syswow64','winsxs','systemapps','systemresources',
               'msocache','config.msi','perflogs','installer','programfiles','drivers','driverstore'})
SYSTEM_SUFFIXES={'.sys','.efi','.dll','.ocx','.drv','.cpl','.mui','.cat','.inf','.msu','.wim','.esd','.scr'}
SYSTEM_NAMES={'bootmgr','bootmgr.efi','ntldr','ntdetect.com','boot.ini','bcd','bootsect.bak',
              'ntuser.dat','usrclass.dat','desktop.ini','ntuser.ini','pagefile.sys','swapfile.sys','hiberfil.sys'}
SYSTEM_ROOTS=tuple(Path(os.environ[name]) for name in ('SystemRoot','ProgramFiles','ProgramFiles(x86)','ProgramData') if os.environ.get(name))

def protected_file(path):
    return (path.name.lower() in SYSTEM_NAMES or path.suffix.lower() in SYSTEM_SUFFIXES | VIRTUAL_DISKS
            or path.name.startswith(('~$','.','$')))

def cleanup_allowed(path):
    # Re-check the resolved Windows path, including short (8.3) aliases, at cleanup time.
    if protected_file(path) or not folder_ok(path.parent):return False
    real=path.resolve(strict=True)
    return not protected_file(real) and folder_ok(real.parent)
HOME = Path.home()
PICS = HOME/'Pictures'
DEFAULT = [p for p in [HOME/'Pictures', HOME/'Desktop', HOME/'Downloads', HOME/'Documents', HOME/'Videos', HOME/'Music'] if p.is_dir()]

def space(n):
    for unit in ('B','KB','MB','GB','TB'):
        if n < 1000 or unit == 'TB':
            return f'{n:,.2f}'.rstrip('0').rstrip('.')+' '+unit
        n /= 1000

def folder_ok(path):
    if not path.is_absolute() or not internal_drive(path.anchor):
        return False
    if any(path.is_relative_to(root) for root in SYSTEM_ROOTS):return False
    for part in (path,*path.parents):
        if part.name and (part.name.lower() in IGNORE or part.name.lower().startswith(('onedrive','$','.')) or part.lstat().st_file_attributes & UNSAFE):
            return False
    return True

def scan_folder_ok(path):
    if not path.is_absolute() or not internal_drive(path.anchor):
        return False
    return not any(part.lstat().st_file_attributes & SCAN_UNSAFE for part in (path,*path.parents))

def signature(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)

@dataclass(frozen=True)
class File:
    path: Path
    sig: tuple
    safe: bool = True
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
    return [str(d) for d in scan_drives()]

def internal_drive(root):
    # USB hard disks can report DRIVE_FIXED, so also check the storage bus.
    if ctypes.windll.kernel32.GetDriveTypeW(str(root))!=3:return False
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    create=kernel.CreateFileW
    create.argtypes=[ctypes.c_wchar_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p]
    create.restype=ctypes.c_void_p
    control=kernel.DeviceIoControl
    control.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint32),ctypes.c_void_p]
    control.restype=ctypes.c_int
    close=kernel.CloseHandle
    close.argtypes=[ctypes.c_void_p]
    close.restype=ctypes.c_int
    handle=create('\\\\.\\'+str(root).rstrip('\\/'),0,7,None,3,0,None)
    if handle in (None,ctypes.c_void_p(-1).value):return False
    try:
        query=(ctypes.c_uint32*3)(0,0,0)
        output=ctypes.create_string_buffer(4096)
        used=ctypes.c_uint32()
        if not control(handle,0x2D1400,query,ctypes.sizeof(query),output,len(output),ctypes.byref(used),None) or used.value<32:return False
        removable=output.raw[10]
        bus=int.from_bytes(output.raw[28:32],'little')
        if removable or bus not in (1,2,3,8,10,11,16,17,18,19):return False
        hotplug=ctypes.create_string_buffer(8)
        used.value=0
        if not control(handle,0x2D0C14,None,0,hotplug,len(hotplug),ctypes.byref(used),None) or used.value<8:return False
        return not any(hotplug.raw[4:7])
    finally:close(handle)

def scan_drives():
    mask=ctypes.windll.kernel32.GetLogicalDrives()
    roots=[Path(chr(65+i)+':'+os.sep) for i in range(26) if mask & (1<<i)]
    return [d for d in roots if internal_drive(d)]

def compact_roots(paths):
    roots=[]
    for path in paths:
        p=Path(os.path.abspath(path))
        if any(r==p or r in p.parents for r in roots):continue
        roots=[r for r in roots if p not in r.parents]
        roots.append(p)
    return roots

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
        for root in compact_roots(roots):
            try:valid=scan_folder_ok(root)
            except OSError:valid=False
            if not valid:
                self.errors+=1
                continue
            self.drive=os.path.splitdrive(str(root))[0]
            base=os.path.abspath(root)
            pending=[base]
            while pending:
                if self.stop:return
                folder=pending.pop()
                try:
                    if os.lstat(folder).st_file_attributes & SCAN_UNSAFE:continue
                    recycle_folder=None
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
                                if recycle_folder is None:
                                    try:recycle_folder=folder_ok(Path(folder))
                                    except OSError:recycle_folder=False
                                path=Path(e.path)
                                info=path.lstat()
                                if info.st_file_attributes & 0x441404 or info.st_size<=LIMITS[0] or not stat.S_ISREG(info.st_mode):continue
                                key=(info.st_dev,info.st_ino) if info.st_ino else path
                                if key in seen:continue
                                seen.add(key)
                                self.files.append(File(path,signature(info),safe=recycle_folder and not bool(info.st_file_attributes & (UNSAFE|1)) and info.st_nlink==1 and not protected_file(path)))
                            except OSError:self.errors+=1
                except OSError:self.errors+=1
        self.files.sort(key=lambda p:p.size,reverse=True)

def current(p,for_scan=False):
    if not (scan_folder_ok(p.path.parent) if for_scan else folder_ok(p.path.parent)):
        raise OSError('Folder unavailable')
    s=p.path.lstat()
    if s.st_file_attributes & (SCAN_UNSAFE if for_scan else UNSAFE) or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or signature(s)!=p.sig:
        raise OSError('File has changed or is linked')
    return s

def digest(f,stopped=None):
    f.seek(0)
    h=hashlib.sha256()
    for chunk in iter(lambda:f.read(1024*1024),b''):
        if stopped and stopped():raise InterruptedError('Scan stopped')
        h.update(chunk)
    return h.digest()

def equal(f,g,stopped=None):
    f.seek(0)
    g.seek(0)
    while True:
        if stopped and stopped():raise InterruptedError('Scan stopped')
        a=f.read(512*1024)
        if a!=g.read(512*1024): return False
        if not a: return f.tell()>0

def priority(p):
    name=str(p.path).lower()
    rank=0 if HOME/'Documents' in p.path.parents else 2 if HOME/'Downloads' in p.path.parents else 1
    copy=bool(re.search(r'\(\d+\)$|\bcopy\b| - copy',p.path.stem,re.I))
    if category(p)=='Photos':
        rank=0 if PICS in p.path.parents else 1 if HOME/'Pictures' in p.path.parents else 3 if HOME/'Downloads' in p.path.parents else 2
        return (p.safe,rank,copy,p.sig[3],len(name),name)
    return (p.safe,copy,rank,len(name),p.sig[3],name)

class Scan:
    @property
    def stop(self):
        return self._stop or (self.cancel_parent is not None and self.cancel_parent.stop)

    @stop.setter
    def stop(self,value):
        self._stop=value

    def __init__(self,quick=False):
        self.quick=quick
        self.cancel_parent=None
        self.phase='Finding files'
        self.progress=None
        self.started=time.monotonic()
        self.count=self.skipped=self.links=0
        self.status='Looking for files…'
        self.stop=False
        self.groups=[]
        self.roots=[]
        self.reasons=defaultdict(int)
        self.examples=[]
        self.types=defaultdict(int)

    def skip(self,reason,path,linked=False):
        if linked:self.links+=1
        else:self.skipped+=1
        self.reasons[reason]+=1
        if len(self.examples)<100:self.examples.append((reason,str(path)))

    def report(self):
        state='Stopped before completion' if self.stop else 'Finished'
        text=[state,'Quick scan skips protected, application and hidden folders.' if self.quick else 'Full comparison','','Selected folders (including subfolders):',*map(str,self.roots),
              '',f'Nonempty files found: {self.count:,}',f'Exact duplicate groups: {len(self.groups):,}',
              '', 'Files found by type:']
        text.extend(f'{name}: {count:,}' for name,count in sorted(self.types.items()))
        text+=['','Skipped entries (a skipped folder can contain many files):']
        text.extend(f'{reason}: {count:,}' for reason,count in sorted(self.reasons.items()))
        if not self.reasons:text.append('None')
        if self.examples:
            text+=['','First 100 skipped entries:']
            text.extend(f'{reason}: {path}' for reason,path in self.examples)
        protected=sum(not p.safe for _,ps in self.groups for p in ps[1:])
        text+=['',f'Review-only duplicate copies: {protected:,}',
               'All file extensions are compared by content, including files without an extension.',
               'Only selected folders are scanned. Both copies must be within those folders.',
               'Whole PC includes internal drives and hidden folders. External and network storage is excluded.',
               'Cloud placeholders, symbolic links, junctions, hard links and inaccessible entries are skipped.',
               'System, application, hidden, read-only and synced copies can be review-only.',
               'Review-only copies cannot be selected or moved by this app.',
               'Matching is exact. Edited, recompressed or converted media is not identical.']
        return '\n'.join(text)

    def run(self,roots):
        self.roots=compact_roots(roots)
        sizes={}
        for root in self.roots:
            try:
                if not scan_folder_ok(root):
                    self.skip('External, network, unverified drive, cloud placeholder or linked folder',root)
                    continue
                pending=[(str(root),folder_ok(root))]
            except OSError as e:
                self.skip(f'Cannot read folder ({type(e).__name__})',root)
                continue
            while pending:
                if self.stop:return
                folder,safe=pending.pop()
                try:
                    # Check each directory on descent, not its entire ancestry for every file.
                    attrs=os.lstat(folder).st_file_attributes
                    if attrs & SCAN_UNSAFE:
                        self.skip('Linked folder or cloud placeholder',folder)
                        continue
                    safe=safe and not (attrs & UNSAFE)
                    self.status=f'Found {self.count:,} files   •   {folder[-72:]}'
                    with os.scandir(folder) as entries:
                        for entry in entries:
                            if self.stop:return
                            try:
                                s=entry.stat(follow_symlinks=False)
                                attrs=s.st_file_attributes
                                if attrs & SCAN_UNSAFE:
                                    self.skip('Link or cloud placeholder',entry.path)
                                    continue
                                if stat.S_ISDIR(s.st_mode):
                                    name=entry.name.lower()
                                    if name in ('$recycle.bin','system volume information'):
                                        self.skip('Recycle Bin or volume metadata',entry.path)
                                    elif self.quick and (name in IGNORE or name.startswith(('$','.')) or attrs & UNSAFE):
                                        self.skip('Protected or hidden folder skipped in Quick scan',entry.path)
                                    else:
                                        pending.append((entry.path,safe and name not in IGNORE and not name.startswith(('onedrive','$','.'))))
                                    continue
                                if not stat.S_ISREG(s.st_mode) or not s.st_size:
                                    self.skip('Empty or non-regular file',entry.path)
                                    continue
                                if self.quick and (attrs & UNSAFE or entry.name.startswith(('$','.'))):
                                    self.skip('Hidden or system file skipped in Quick scan',entry.path)
                                    continue
                                # Windows directory entries already include size and time. Delay
                                # opening files and querying their IDs until another size matches.
                                suffix=os.path.splitext(entry.name)[1].lower()
                                item=(entry.path,s.st_mtime_ns,safe and not entry.name.startswith(('~$','.')) and suffix not in VIRTUAL_DISKS)
                                sizes.setdefault(s.st_size,[]).append(item)
                                self.types[TYPES.get(suffix,'Other')]+=1
                                self.count+=1
                            except OSError as e:self.skip(f'Cannot inspect entry ({type(e).__name__})',entry.path)
                except OSError as e:self.skip(f'Cannot read folder ({type(e).__name__})',folder)
        total=sum(len(items) for items in sizes.values() if len(items)>1)
        done=0
        self.phase='Comparing contents'
        self.progress=0.0
        # Give big files sequential disk access. Batch smaller files so a
        # bounded pool can overlap Windows open/read waits without queuing
        # hundreds of thousands of futures or retaining the entire index.
        def batches():
            batch=[]
            count=0
            for size in sorted(sizes,reverse=True):
                if self.stop:return
                items=sizes.pop(size)
                if len(items)<2:continue
                if size>=1024*1024:
                    yield [(size,items)]
                    continue
                batch.append((size,items))
                count+=len(items)
                if count>=64:
                    yield batch
                    batch=[]
                    count=0
            if batch:yield batch

        def compare_batch(batch):
            worker=Scan()
            worker.cancel_parent=self
            for size,items in batch:
                if self.stop:break
                try:worker.compare_size(size,items)
                except InterruptedError:
                    if not self.stop:raise
                    break
            return worker,sum(len(items) for _,items in batch)

        def advance(n):
            nonlocal done
            done+=n
            self.progress=done/max(1,total)
            self.status=f'{done:,} of {total:,} candidates   •   {len(self.groups):,} matching groups'

        from concurrent.futures import ThreadPoolExecutor
        from collections import deque
        pending=deque()
        def collect():
            worker,n=pending.popleft().result()
            self.groups.extend(worker.groups)
            self.links+=worker.links
            self.skipped+=worker.skipped
            for reason,c in worker.reasons.items():self.reasons[reason]+=c
            self.examples.extend(worker.examples[:100-len(self.examples)])
            advance(n)
        with ThreadPoolExecutor(max_workers=4,thread_name_prefix='FileMatch') as pool:
            for batch in batches():
                if self.stop:return
                if batch[0][0]>=1024*1024 or total<128:
                    for size,items in batch:
                        self.status=f'Comparing {len(items):,} files of {space(size)} each'
                        try:self.compare_size(size,items)
                        except InterruptedError:
                            if self.stop:return
                            raise
                        advance(len(items))
                else:
                    pending.append(pool.submit(compare_batch,batch))
                    if len(pending)>=8:collect()
            while pending and not self.stop:collect()
        if self.stop:return
        self.phase='Sorting results'
        self.progress=1.0
        self.groups.sort(key=lambda x:x[1][0].size*(len(x[1])-1),reverse=True)


    def candidate(self,item,size):
        path,mtime,safe=item
        s=os.lstat(path)
        if s.st_nlink!=1:
            self.skip('Hard-linked file',path,linked=True)
            return None
        if (s.st_file_attributes & SCAN_UNSAFE or not stat.S_ISREG(s.st_mode)
                or s.st_size!=size or s.st_mtime_ns!=mtime):
            raise OSError('Changed since enumeration')
        path=Path(path)
        return File(path,signature(s),safe and not bool(s.st_file_attributes & (UNSAFE|1)) and not protected_file(path))

    def record(self,h,files):
        if len(files)>1:
            self.groups.append((h,sorted(files,key=priority)))

    def compare_size(self,size,items):
        # Group small files directly by their bytes. Bound memory even when a
        # single size occurs many thousands of times.
        small=size<=131072 and size*len(items)<=16*1024*1024
        bins=defaultdict(list)
        ids=set()
        for item in items:
            if self.stop:raise InterruptedError
            try:
                p=self.candidate(item,size)
                if p is None:continue
                if p.sig[:2] in ids:
                    self.skip('Repeated file identity',p.path,linked=True)
                    continue
                ids.add(p.sig[:2])
                if small:
                    with p.path.open('rb') as f:
                        data=f.read(size+1)
                        if len(data)!=size or signature(os.fstat(f.fileno()))!=p.sig:raise OSError('File changed')
                    bins[data].append(p)
                elif size>=4*1024*1024:
                    # Samples can rule out a match, never prove one.
                    with p.path.open('rb') as f:
                        sample=hashlib.sha256()
                        for pos in (0,size//2,size-16384):
                            f.seek(pos)
                            sample.update(f.read(16384))
                    bins[sample.digest()].append(p)
                else:bins[None].append(p)
            except OSError as e:self.skip(f'Cannot compare file ({type(e).__name__})',item[0])
        for key,ps in bins.items():
            if self.stop:raise InterruptedError
            if len(ps)<2:continue
            if small:self.record(hashlib.sha256(key).digest(),ps)
            elif len(ps)<=16:self.stream_group(ps)
            else:self.crowded_group(ps)

    def stream_group(self,ps):
        # Split on exact block contents. Each surviving branch inherits the
        # hash of its common prefix, so no second full video read is needed.
        from contextlib import ExitStack
        with ExitStack() as stack:
            handles={}
            for p in ps:
                try:handles[p]=stack.enter_context(p.path.open('rb'))
                except OSError as e:self.skip(f'Cannot open file ({type(e).__name__})',p.path)
            active=[(list(handles),hashlib.sha256())]
            size=ps[0].size
            for offset in range(0,size,1024*1024):
                if not active:return
                if size>=64*1024*1024:
                    self.status=f'Verifying {len(ps)} files   •   {space(offset)} of {space(size)} each   •   {ps[0].path.name[:36]}'
                length=min(1024*1024,size-offset)
                following=[]
                for group,prefix in active:
                    blocks=[]
                    for p in group:
                        if self.stop:raise InterruptedError
                        try:
                            block=handles[p].read(length)
                            if len(block)!=length:raise OSError('Short read')
                            # Compare common blocks directly, avoiding a second hash
                            # of every megabyte of each identical video.
                            for known,part in blocks:
                                if block==known:
                                    part.append(p)
                                    break
                            else:blocks.append((block,[p]))
                        except OSError as e:self.skip(f'Cannot read file ({type(e).__name__})',p.path)
                    for data,part in blocks:
                        if len(part)<2:continue
                        h=prefix.copy()
                        h.update(data)
                        following.append((part,h))
                active=following
            for group,h in active:
                verified=[]
                for p in group:
                    try:
                        if signature(os.fstat(handles[p].fileno()))!=p.sig:raise OSError('File changed')
                        verified.append(p)
                    except OSError:self.skip('File changed during comparison',p.path)
                self.record(h.digest(),verified)

    def crowded_group(self,ps):
        # Bound simultaneous open handles for unusually large sets.
        buckets=defaultdict(list)
        for p in ps:
            if self.stop:raise InterruptedError
            try:
                with p.path.open('rb') as f:
                    h=digest(f,lambda:self.stop)
                    if signature(os.fstat(f.fileno()))!=p.sig:raise OSError('File changed')
                buckets[h].append(p)
            except InterruptedError:raise
            except OSError:self.skip('Cannot read file',p.path)
        for h,group in buckets.items():
            if len(group)<2:continue
            verified=[]
            for p in group:
                if self.stop:raise InterruptedError
                try:
                    if signature(p.path.lstat())!=p.sig:raise OSError('Changed')
                    if not verified:verified.append(p)
                    else:
                        with verified[0].path.open('rb') as f,p.path.open('rb') as g:
                            if equal(f,g,lambda:self.stop):verified.append(p)
                            else:self.skip('Content changed',p.path)
                except InterruptedError:raise
                except OSError:self.skip('Cannot verify copy',p.path)
            self.record(h,verified)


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
    s=path.lstat()
    if not cleanup_allowed(path) or s.st_file_attributes & (UNSAFE|1) or s.st_nlink!=1 or not stat.S_ISREG(s.st_mode):
        raise OSError('Protected file')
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
    if not extra.safe or not cleanup_allowed(extra.path):raise OSError('This copy is review-only and cannot be recycled by FileMatch')
    if keep.path==extra.path or keep.sig[:2]==extra.sig[:2] or keep.size!=extra.size:
        raise OSError('No independent original')
    current(keep,for_scan=True)
    if current(extra).st_file_attributes & 1:raise OSError('Read-only file')
    # Windows keeps this reference open without delete sharing during recycling.
    with keep.path.open('rb') as original:
        with extra.path.open('rb') as copy:
            if signature(os.fstat(original.fileno()))!=keep.sig or signature(os.fstat(copy.fileno()))!=extra.sig:
                raise OSError('File replaced')
            if digest(original)!=h or not equal(original,copy):
                raise OSError('Content changed')
        current(keep,for_scan=True)
        if current(extra).st_file_attributes & 1 or not cleanup_allowed(extra.path):raise OSError('Protected file')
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

def recycle_large(p,action=recycle):
    if not p.safe or not cleanup_allowed(p.path):
        raise OSError('Protected files and virtual disks are review-only')
    if current(p).st_file_attributes & 1:raise OSError('Read-only file')
    action(p.path)



import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from PIL import Image,ImageOps,ImageTk

from datetime import datetime

NAVY='#162c3d'
TEAL='#0d8074'
MUTED='#64748b'
BG='#eef3f7'
WHITE='#ffffff'
SCOPES=['All folders','Same folder']+[d[:2]+' drive' for d in fixed_drives()]
KINDS=['All types',*CATEGORIES,'Other']
FONT='Segoe UI'

def label(parent,text,size=10,color=NAVY,bold=False,**kw):
    return tk.Label(parent,text=text,bg=parent['bg'],fg=color,font=(FONT,size,'bold' if bold else 'normal'),**kw)
def button(parent,text,cmd,bg=WHITE,fg=NAVY):
    return tk.Button(parent,text=text,command=cmd,bg=bg,fg=fg,activebackground='#d7eee9',activeforeground=NAVY,
                     padx=14,pady=8,bd=0,relief='flat',highlightthickness=1,
                     highlightbackground='#dbe5ec' if bg==WHITE else bg,highlightcolor='#33b5a3',
                     font=(FONT,9,'bold'),cursor='hand2',disabledforeground='#91a4b4')

class LargePage:
    def __init__(self,owner,bar):
        self.owner=owner
        self.panel=tk.Frame(owner.r,bg=BG,padx=18,pady=12)
        self.actions=tk.Frame(bar,bg=NAVY)
        self.roots=None
        self.restart=False
        self.whole=button(self.actions,'Whole PC',self.whole_pc)
        self.whole.pack(side='left')
        self.pick=button(self.actions,'Choose folders',lambda:owner.folders(True))
        self.pick.pack(side='left',padx=8)
        self.refresh=button(self.actions,'Scan drives',self.start,TEAL,WHITE)
        for control in (self.whole,self.pick,self.refresh):control.config(padx=8)
        self.refresh.pack(side='right')
        self.job=None
        self.entries=[]
        self.filtered=[]
        self.marked=set()
        self.recycling=False
        self.recycle_events=queue.Queue()
        self.sort_col='Size'
        self.desc=True
        self.limit=LIMITS[2]
        self.bar=tk.Frame(self.panel,bg=BG)
        self.bar.pack(fill='x',pady=(0,10))
        self.status=label(self.bar,'',10,MUTED)
        self.status.pack(side='right')
        label(self.bar,'Explore your storage',14,NAVY,True).pack(side='left')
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
        foot=tk.Frame(self.panel,bg=WHITE,padx=10,pady=6)
        foot.pack(side='bottom',fill='x',pady=(8,0))
        self.recycle_btn=button(foot,'Move to Recycle Bin',self.confirm,'#a53530',WHITE)
        self.recycle_btn.pack(side='right')
        self.select_btn=button(foot,'Select file',self.toggle_one)
        self.select_btn.pack(side='right',padx=8)
        self.clear_btn=button(foot,'Clear',self.clear)
        self.clear_btn.pack(side='right')
        self.chosen=label(foot,'',10,NAVY,True)
        self.chosen.pack(side='left')
        self.path=label(self.panel,'',10,NAVY,anchor='w',justify='left')
        self.path.pack(side='bottom',fill='x',pady=(6,0))
        self.path.bind('<Configure>',lambda e:self.path.config(wraplength=max(e.width-12,100)))
        label(self.panel,'Select files to move to the Recycle Bin after confirmation. Protected locations and virtual disks are review-only. External devices are excluded.',9,MUTED,anchor='w').pack(side='bottom',fill='x',pady=(8,0))
        table=tk.Frame(self.panel,bg=WHITE)
        table.pack(fill='both',expand=True)
        self.keys={'Size':lambda p:p.size,'File name':lambda p:p.path.name.lower(),'Type':large_type,
                   'Drive':lambda p:p.path.drive,'Modified':lambda p:p.sig[3],'Folder':lambda p:str(p.path.parent).lower()}
        self.tree=owner.table(table,[('Select',105),*list(zip(self.keys,[112,285,145,82,145,320]))],True)
        for col in self.keys:
            self.tree.heading(col,command=lambda c=col:self.sort(c))
        self.tree.bind('<<TreeviewSelect>>',lambda e:self.details())
        self.tree.bind('<Double-1>',lambda e:self.explore() if self.tree.identify_row(e.y) else None)
        self.tree.bind('<Return>',lambda e:self.explore())
        self.tree.bind('<Control-c>',lambda e:self.copy())
        self.tree.bind('<space>',lambda e:self.toggle_one())
        self.tree.bind('<ButtonRelease-1>',lambda e:self.toggle_one() if self.tree.identify_column(e.x)=='#1' and self.tree.identify_row(e.y) else None)
        self.render()

    def whole_pc(self):
        if self.recycling:return
        self.roots=None
        self.start()

    def start(self):
        if self.recycling:return
        if getattr(self,'thread',None) and self.thread.is_alive():
            self.restart=True
            self.stop()
            return
        self.whole.config(state='disabled')
        self.restart=False
        roots=self.roots or fixed_drives()
        self.drive.configure(values=['All drives']+list(dict.fromkeys(str(d)[:2] for d in roots)))
        self.drive.current(0)
        self.kind.current(0)
        self.job=LargeScan()
        self.entries=[]
        self.marked.clear()
        self.failure=''
        self.render()
        self.refresh.config(text='Stop scan',command=self.stop,state='normal')
        self.status.config(text='Checking selected folders…' if self.roots else 'Checking local drives…')
        def worker():
            try:self.job.run(roots[::-1])
            except Exception as err:self.failure=str(err)
        self.thread=threading.Thread(target=worker,daemon=True)
        self.thread.start()
        self.panel.after(250,self.poll,self.job)

    def stop(self):
        self.job.stop=True
        self.refresh.config(state='disabled')

    def poll(self,job):
        if job is not self.job:return
        running=self.thread.is_alive()
        if not running and self.restart:
            self.restart=False
            self.start()
            return
        if len(self.entries)!=len(self.job.files) or not running:
            self.entries=list(self.job.files)
            self.render()
        if running:
            self.status.config(text=f'Checking {self.job.drive}   •   {self.job.count:,} files scanned')
            self.panel.after(250 if self.restart else 800,self.poll,job)
        else:
            state='Partial scan' if self.job.stop or self.failure else 'Scan complete'
            if self.roots:state+=f' ({len(self.roots)} selected)'
            self.status.config(text=f'{state}   •   {self.job.count:,} files checked   •   {self.job.errors:,} unavailable')
            self.whole.config(state='normal')
            self.pick.config(state='normal')
            self.refresh.config(text='Scan folders again' if self.roots else 'Scan drives again',command=self.start,state='normal')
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
        self.marked.intersection_update(self.filtered)
        self.summary.config(text=f'{len(self.filtered):,} files   •   {space(sum(p.size for p in self.filtered))} total')
        for col in self.keys:
            self.tree.heading(col,text=col+((' ▼' if self.desc else ' ▲') if col==self.sort_col else ''))
        for i,p in enumerate(self.filtered):
            try:date=datetime.fromtimestamp(p.sig[3]/1e9).strftime('%d %b %Y')
            except (OSError,OverflowError,ValueError):date='—'
            action='Review only' if not p.safe else '☑  Bin' if p in self.marked else '☐'
            self.tree.insert('','end',iid=str(i),values=(action,space(p.size),p.path.name,large_type(p),p.path.drive,date,str(p.path.parent)))
            if p==old:self.tree.selection_set(str(i))
        if self.tree.selection():self.tree.yview_moveto(scroll)
        self.details()

    def details(self):
        p=self.selected()
        for btn in (self.open_btn,self.copy_btn):btn.config(state='normal' if p else 'disabled')
        ready=not self.recycling and not self.owner.busy and not (hasattr(self,'thread') and self.thread.is_alive())
        self.select_btn.config(state='normal' if ready and p and p.safe else 'disabled',text='Unselect file' if p in self.marked else 'Select file')
        self.clear_btn.config(state='normal' if ready and self.marked else 'disabled')
        self.recycle_btn.config(state='normal' if ready and self.marked else 'disabled')
        self.chosen.config(text=f'{len(self.marked):,} selected  •  {space(sum(q.size for q in self.marked))}')
        self.path.config(text=(str(p.path)+('   •   Review only: protected location or virtual disk' if not p.safe else '')) if p else 'Select a file to see its full path. Double-click to locate it in Explorer.' if self.filtered else 'No files match these filters yet.')

    def toggle_one(self):
        if self.recycling or self.owner.busy or (hasattr(self,'thread') and self.thread.is_alive()):return
        p=self.selected()
        if not p or not p.safe:return
        self.marked.symmetric_difference_update({p})
        self.render()

    def clear(self):
        if self.recycling:return
        self.marked.clear()
        self.render()

    def confirm(self):
        if self.recycling or self.owner.busy or not self.marked or (hasattr(self,'thread') and self.thread.is_alive()):return
        plan=sorted(self.marked,key=lambda p:str(p.path).lower())
        if any(not p.safe for p in plan):return
        paths='\n'.join(str(p.path) for p in plan[:12])
        if len(plan)>12:paths+=f'\n...and {len(plan)-12:,} more files'
        prompt=f'Move {len(plan):,} selected large files ({space(sum(p.size for p in plan))}) to the Windows Recycle Bin?\n\n{paths}\n\nThese files will be moved even if no duplicate exists. Review the paths and keep backups. Windows can refuse files that are too large for its Recycle Bin. Continue?'
        if not messagebox.askyesno('Review selected large files',prompt,default='no',icon='warning',parent=self.owner.r):return
        self.recycling=True
        self.whole.config(state='disabled')
        self.pick.config(state='disabled')
        self.recycle_stop=False
        self.owner.dup_tab.config(state='disabled')
        self.owner.big_tab.config(state='disabled')
        self.refresh.config(text='Stop moving',command=lambda:setattr(self,'recycle_stop',True))
        self.details()
        def worker():
            done=[]
            problem=''
            for p in plan:
                if self.recycle_stop:break
                try:recycle_large(p)
                except Exception as err:
                    problem=f'{p.path}\n{err}'
                    break
                done.append(p)
            self.recycle_events.put((done,problem))
        threading.Thread(target=worker,daemon=False).start()
        self.panel.after(100,self.poll_recycle)

    def poll_recycle(self):
        try:done,problem=self.recycle_events.get_nowait()
        except queue.Empty:
            self.panel.after(100,self.poll_recycle)
            return
        self.recycling=False
        self.entries=[p for p in self.entries if p not in done]
        if self.job:self.job.files=[p for p in self.job.files if p not in done]
        self.marked.clear()
        self.owner.dup_tab.config(state='normal')
        self.owner.big_tab.config(state='normal')
        self.whole.config(state='normal')
        self.pick.config(state='normal')
        self.refresh.config(text='Scan folders again' if self.roots else 'Scan drives again',command=self.start,state='normal')
        self.render()
        text=f'{len(done):,} files moved to the Recycle Bin.'
        if problem:text+='\nStopped. Review this file before retrying:\n'+problem
        if self.recycle_stop:text+='\nStopped at your request.'
        text+='\nReview the Recycle Bin before emptying it to free disk space.'
        self.status.config(text=f'{len(done):,} files recycled'+(' • Stopped' if problem or self.recycle_stop else ''))
        messagebox.showinfo('Large files',text,parent=self.owner.r)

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
        self.quick=False
        self.search_timer=None
        self.page_rows=[]
        self.page=0
        self.custom=False
        self.next_roots=None
        self.roots=scan_drives()
        self.current=None
        self.visible=[]
        self.preview_id=0
        self.thumbnail=None
        self.previews=queue.Queue()
        r.protocol('WM_DELETE_WINDOW',self.close)
        style=ttk.Style()
        style.theme_use('clam')
        style.configure('Scan.Horizontal.TProgressbar',background=TEAL,troughcolor='#e5eff2',borderwidth=0,lightcolor=TEAL,darkcolor=TEAL,thickness=8)
        style.configure('Treeview',font=(FONT,10),rowheight=38,background=WHITE,fieldbackground=WHITE,borderwidth=0,foreground=NAVY)
        style.configure('Treeview.Heading',font=(FONT,9,'bold'),background='#e8eff4',foreground=MUTED,relief='flat',padding=(8,9))
        style.map('Treeview',background=[('selected','#d6eee8')],foreground=[('selected','#0a5f56')])
        style.configure('TCombobox',padding=(8,6),arrowsize=13,fieldbackground=WHITE,foreground=NAVY)
        style.map('TCombobox',fieldbackground=[('readonly',WHITE)],selectbackground=[('readonly',WHITE)],selectforeground=[('readonly',NAVY)])
        label(r,'by Harsh Trivedi',9,MUTED,anchor='e',padx=20,pady=7).pack(side='bottom',fill='x')
        top=tk.Frame(r,bg=NAVY,padx=20,pady=14)
        top.pack(fill='x')
        logo=label(top,'F',19,WHITE,True,padx=12,pady=2)
        logo.configure(bg=TEAL)
        logo.pack(side='left',padx=(0,10))
        brand=tk.Frame(top,bg=NAVY)
        brand.pack(side='left')
        label(brand,'FileMatch',18,WHITE,True).pack(anchor='w')
        label(brand,'Find copies. Reclaim space.',8,'#a8c4d1').pack(anchor='w')
        self.dup_tab=button(top,'Duplicates',lambda:self.switch(False))
        self.dup_tab.pack(side='left',padx=(25,6))
        self.big_tab=button(top,'Large files',lambda:self.switch(True))
        self.big_tab.pack(side='left')
        button(top,'About',self.about,NAVY,WHITE).pack(side='left',padx=6)
        self.dup_actions=tk.Frame(top,bg=NAVY)
        self.startbtn=button(self.dup_actions,'New scan',self.landing)
        self.startbtn.pack(side='left',padx=6)
        self.scanbtn=button(self.dup_actions,'Scan again',self.scan,TEAL,WHITE)
        self.scanbtn.pack(side='right')
        self.folderbtn=button(self.dup_actions,'Choose folders',self.folders)
        self.folderbtn.pack(side='right',padx=10)
        self.wholebtn=button(self.dup_actions,'Whole PC',self.whole_pc)
        # Whole PC is available from New scan.
        self.reportbtn=button(self.dup_actions,'Scan report',self.scan_report)
        self.reportbtn.pack(side='right',padx=8)
        for b in (self.wholebtn,self.scanbtn,self.reportbtn,self.folderbtn):b.config(padx=8)
        self.reportbtn.config(state='disabled')
        self.large=LargePage(self,top)
        self.duplicate_panel=tk.Frame(self.r,bg=BG)
        r=self.duplicate_panel
        self.location=label(r,'Whole PC   •   Internal drives only',9,TEAL,anchor='w')
        self.location.pack(fill='x',padx=20,pady=(10,0))
        self.status=label(r,'',12,NAVY,True,anchor='w')
        self.status.pack(fill='x',padx=20,pady=(3,6))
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
        self.totals.configure(bg='#dcefe9',padx=10,pady=5)
        self.totals.pack(side='left',padx=4)
        self.search=tk.StringVar()
        self.search.trace_add('write',self.search_changed)
        searchbar=tk.Frame(row,bg=WHITE,padx=10,pady=6)
        self.search_box=tk.Entry(searchbar,font=(FONT,10),bd=0,fg=NAVY,textvariable=self.search,width=15)
        label(searchbar,'Find extras',9,MUTED,True).pack(side='left',padx=(0,8))
        self.search_box.pack(side='left',expand=True,fill='x')
        self.r.bind('<Control-f>',lambda e:self.search_box.focus_set() if self.search_box.winfo_ismapped() and not self.welcome.place_info() else None)
        self.allbtn=button(row,'Select all extras',self.select_all,TEAL,WHITE)
        self.allbtn.pack(side='right')
        self.shownbtn=button(row,'Select filtered',self.select_shown)
        self.shownbtn.pack(side='right',padx=(8,0))
        self.clearbtn=button(row,'Clear',self.clear)
        self.clearbtn.pack(side='right',padx=8)
        searchbar.pack(side='left',padx=6,fill='x',expand=True)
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
        left=tk.Frame(body,bg=WHITE,width=360,highlightthickness=1,highlightbackground='#dbe5ec')
        left.pack(side='left',fill='y',padx=(0,12))
        left.pack_propagate(False)
        pages=tk.Frame(left,bg=WHITE,padx=6,pady=4)
        pages.pack(side='bottom',fill='x')
        self.prev=button(pages,'‹ Back',lambda:self.render_page(self.page-1),BG)
        self.prev.pack(side='left')
        self.next=button(pages,'Next ›',lambda:self.render_page(self.page+1),BG)
        self.next.pack(side='right')
        self.page_label=label(pages,'',9,MUTED,True)
        self.page_label.pack(expand=True)
        self.list=self.table(left,[('File name',130),('Extra',54),('Size',88),('Picked',64)])
        self.list.bind('<<TreeviewSelect>>',self.pick_group)
        right=tk.Frame(body,bg=WHITE,padx=14,pady=12,highlightthickness=1,highlightbackground='#dbe5ec')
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
        self.build_start()
        self.started=False
        self.switch(large_first)
        self.r.after(120,self.poll)

    def build_start(self):
        panel=self.welcome=tk.Frame(self.duplicate_panel,bg=BG)
        center=tk.Frame(panel,bg=BG)
        center.place(relx=.5,rely=.46,anchor='center',relwidth=.93)
        label(center,'DUPLICATE FINDER',9,TEAL,True).pack()
        label(center,'Where should we look?',23,NAVY,True).pack(pady=(4,3))
        label(center,'Files are compared by content, even when names or extensions change.',11,MUTED).pack()
        cards=tk.Frame(center,bg=BG)
        cards.pack(fill='x',pady=(24,20))
        for n,(title,detail,cmd,accent,tint) in enumerate([
            ('Quick scan','Search internal drives for personal files. Skip hidden, system and app folders.',self.quick_scan,TEAL,'#dcf5ed'),
            ('Choose folders','Browse or paste one or more paths. Compare files across all their subfolders.',self.folders,'#355ac2','#e6edff'),
            ('Whole PC','Check every accessible internal drive, including protected locations. Takes longer.',self.whole_pc,'#7553b4','#efe9ff')]):
            cards.columnconfigure(n,weight=1,uniform='cards')
            card=tk.Frame(cards,bg=WHITE,padx=20,pady=18,highlightthickness=1,highlightbackground='#dbe4ed')
            card.grid(row=0,column=n,padx=7,sticky='nsew')
            icon=tk.Canvas(card,width=48,height=48,bg=WHITE,highlightthickness=0)
            icon.pack(anchor='w')
            icon.create_oval(0,0,47,47,fill=tint,outline='')
            if n==0:
                icon.create_polygon(27,8,13,26,22,26,20,40,35,20,26,20,fill=accent)
            elif n==1:
                icon.create_line(11,33,11,14,20,14,24,18,36,18,36,33,11,33,fill=accent,width=2,joinstyle='round')
                icon.create_line(12,21,36,21,fill=accent,width=2)
            else:
                icon.create_rectangle(10,14,37,31,outline=accent,width=2)
                icon.create_line(24,31,24,36,fill=accent,width=2)
                icon.create_line(17,36,31,36,fill=accent,width=2)
            label(card,title,14,NAVY,True).pack(anchor='w',pady=(10,3))
            text=label(card,detail,10,MUTED,justify='left',anchor='nw',wraplength=240)
            text.pack(fill='x',pady=(0,16))
            card.bind('<Configure>',lambda event,t=text:t.configure(wraplength=max(125,event.width-46)))
            action=button(card,('Start quick scan','Choose folders…','Scan whole PC')[n],cmd,accent if n==0 else tint,WHITE if n==0 else accent)
            action.pack(side='bottom',fill='x')
            for widget in (card,icon,*[child for child in card.winfo_children() if isinstance(child,tk.Label)]):
                widget.configure(cursor='hand2')
                widget.bind('<Button-1>',lambda e,fn=cmd:fn())
        label(center,'Internal drives only     •     Files stay on this PC     •     Review before recycling',9,MUTED).pack()
        self.back_results=button(panel,'‹ Back to results',self.resume_results,BG,TEAL)
        self.activity=tk.Frame(self.duplicate_panel,bg=BG)
        card=tk.Frame(self.activity,bg=WHITE,padx=30,pady=26,highlightthickness=1,highlightbackground='#dae4ef')
        card.place(relx=.5,rely=.46,relwidth=.74,anchor='center')
        self.stage=label(card,'Finding files',17,NAVY,True,anchor='w')
        self.stage.pack(fill='x')
        self.activity_scope=label(card,'',10,MUTED,anchor='w')
        self.activity_scope.pack(fill='x',pady=(2,16))
        self.meter=ttk.Progressbar(card,mode='indeterminate',maximum=100,style='Scan.Horizontal.TProgressbar')
        self.meter.pack(fill='x')
        self.scan_stats=label(card,'',11,TEAL,True,anchor='w')
        self.scan_stats.pack(fill='x',pady=(14,4))
        self.scan_detail=label(card,'',9,MUTED,anchor='w')
        self.scan_detail.pack(fill='x')
        label(card,'You can stop the scan at any time. No files will be moved.',9,MUTED,anchor='w').pack(fill='x',pady=(18,0))

    def landing(self):
        if self.busy:return
        self.welcome.place(relwidth=1,relheight=1)
        self.welcome.lift()
        if hasattr(self,'job'):self.back_results.place(x=14,y=3)
        self.dup_actions.pack_forget()

    def resume_results(self):
        self.welcome.place_forget()
        self.dup_actions.pack(side='right')

    def quick_scan(self):
        self.whole_pc(quick=True)

    def render_page(self,number,focus=None):
        pages=max(1,(len(self.visible)+99)//100)
        self.page=max(0,min(number,pages-1))
        self.prev.config(state='normal' if self.page else 'disabled')
        self.next.config(state='normal' if self.page+1<pages else 'disabled')
        self.page_label.config(text=f'{self.page+1:,} / {pages:,}')
        self.current=None
        self.preview_id+=1
        self.list.delete(*self.list.get_children())
        self.files.delete(*self.files.get_children())
        self.page_rows=self.visible[self.page*100:self.page*100+100]
        for i,eligible in self.page_rows:
            keeper=self.groups[i][1][0]
            self.list.insert('','end',iid=str(i),values=(keeper.path.name,len(eligible),space(len(eligible)*keeper.size),'–'))
        if self.page_rows:
            key=str(focus) if focus is not None and self.list.exists(str(focus)) else str(self.page_rows[0][0])
            self.list.selection_set(key)
            self.list.see(key)
        self.update_count()
        self.details()

    def search_changed(self,*args):
        if self.search_timer:self.r.after_cancel(self.search_timer)
        self.search_timer=self.r.after(180,self.filter)
        self.go.configure(state='disabled')


    def about(self):
        dialog=tk.Toplevel(self.r)
        dialog.title('About FileMatch')
        dialog.geometry('700x470')
        dialog.transient(self.r)
        dialog.configure(bg=BG,padx=16,pady=14)
        label(dialog,'FileMatch 1.0.5   /   Windows x64',14,NAVY,True).pack(anchor='w')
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
        if self.busy=='clean' or self.large.recycling:return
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
            if not self.welcome.place_info():self.dup_actions.pack(side='right')
            self.duplicate_panel.pack(fill='both',expand=True)
            if not self.started:
                self.started=True
                self.status.config(text='Find exact duplicates across your internal drives')
                self.pic.config(text='Scan checks your internal drives, including subfolders. Choose folders to limit the search.')
                self.note.config(text='All names, file types and subfolders are compared. External devices are excluded. Protected copies are review-only. No files are selected automatically.')
                self.scanbtn.config(text='Scan')
                self.update_count()
                self.details()
                self.landing()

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

    def folders(self,large=False):
        if self.busy=='clean' or self.large.recycling:return
        win=tk.Toplevel(self.r)
        win.title('Choose folders')
        win.transient(self.r)
        win.configure(bg=BG,padx=20,pady=18)
        win.grab_set()
        win.bind('<Escape>',lambda e:win.destroy())
        label(win,'Where should FileMatch look?',14,NAVY,True).pack(anchor='w')
        label(win,'Only the folders below and their subfolders will be scanned. Internal drives only.',10,MUTED).pack(anchor='w',pady=(3,12))
        entryrow=tk.Frame(win,bg=BG)
        entryrow.pack(fill='x')
        entry=tk.Entry(entryrow,font=(FONT,11),bd=0,highlightthickness=1,highlightbackground='#c8d5df')
        entry.pack(side='left',fill='x',expand=True,ipady=8,padx=(0,6))
        panel=tk.Frame(win,bg=WHITE,padx=8,pady=6)
        panel.pack(fill='both',expand=True,pady=(12,4))
        box=tk.Listbox(panel,width=65,height=7,font=(FONT,10),bd=0,selectmode='extended',exportselection=False,
                       fg=NAVY,selectbackground='#d6eee8',selectforeground=NAVY,activestyle='none')
        for axis,side,fill in [('x','bottom','x'),('y','right','y')]:
            bar=ttk.Scrollbar(panel,orient='horizontal' if axis=='x' else 'vertical',command=getattr(box,axis+'view'))
            bar.pack(side=side,fill=fill)
            box.configure(**{axis+'scrollcommand':bar.set})
        box.pack(fill='both',expand=True)
        status=label(win,'',9,TEAL,anchor='w')
        status.pack(fill='x',pady=(2,12))
        footer=tk.Frame(win,bg=BG)
        footer.pack(fill='x')
        def show(paths):
            roots=compact_roots(paths)
            box.delete(0,'end')
            if roots:box.insert('end',*map(str,roots))
            status.config(text=f'{len(roots)} selected  •  Subfolders included' if roots else 'Browse or paste a folder path above to start.')
        def validated(raw):
            path=Path(raw.strip().strip('"'))
            try:
                if (path.is_absolute() and not path.anchor.startswith('\\') and '..' not in path.parts
                        and not any(x.lower() in ('$recycle.bin','system volume information') for x in path.parts)
                        and scan_folder_ok(path) and path.is_dir()):
                    with os.scandir(path):pass
                    return path
            except (OSError,ValueError):pass
            messagebox.showinfo('Choose folders','Choose an accessible folder on an internal drive. Links, cloud placeholders and external drives are excluded.\n\n'+str(path),parent=win)
        def add(raw):
            path=validated(raw)
            if path is None:return False
            old=list(box.get(0,'end'))
            show([*old,path])
            if old==list(box.get(0,'end')):status.config(text='Already included in the folders above.')
            entry.delete(0,'end')
            return True
        def browse():
            d=filedialog.askdirectory(parent=win,mustexist=True,title='Add a folder to scan')
            return bool(d) and add(d)
        def remove():
            for i in reversed(box.curselection()):box.delete(i)
            show(box.get(0,'end'))
        def apply():
            if entry.get().strip() and not add(entry.get()):return
            paths=[validated(d) for d in box.get(0,'end')]
            if not paths:
                if not browse():return
                paths=list(map(Path,box.get(0,'end')))
            if None in paths:return
            win.destroy()
            if large:
                self.large.roots=paths
                self.large.start()
            elif self.busy=='scan':
                self.next_roots=paths
                self.stop()
            else:
                self.quick=False
                self.custom=True
                self.roots=paths
                self.scan()
        button(entryrow,'Add path',lambda:add(entry.get())).pack(side='left',padx=(0,6))
        button(entryrow,'Browse…',browse,TEAL,WHITE).pack(side='left')
        entry.bind('<Return>',lambda e:add(entry.get()))
        box.bind('<Delete>',lambda e:remove())
        button(footer,'Remove',remove).pack(side='left')
        button(footer,'Clear all',lambda:show([])).pack(side='left',padx=6)
        button(footer,'Personal folders',lambda:show(DEFAULT)).pack(side='left')
        button(footer,'Scan folders',apply,TEAL,WHITE).pack(side='right')
        button(footer,'Cancel',win.destroy).pack(side='right',padx=6)
        show((self.large.roots or []) if large else self.roots if self.custom else [])
        entry.focus_set()


    def whole_pc(self,quick=False):
        if self.busy:return
        self.quick=quick
        roots=scan_drives()
        if not roots:return messagebox.showinfo('Whole PC','No internal drives could be verified. External and network devices are excluded.',parent=self.r)
        self.custom=False
        self.roots=roots
        self.scan()

    def scan_report(self):
        if self.busy or not hasattr(self,'job'):return
        dialog=tk.Toplevel(self.r)
        dialog.title('FileMatch scan report')
        dialog.geometry('850x600')
        dialog.transient(self.r)
        from tkinter.scrolledtext import ScrolledText
        txt=ScrolledText(dialog,wrap='word',font=(FONT,10),padx=12,pady=12)
        txt.pack(fill='both',expand=True)
        txt.insert('1.0',self.job.report())
        txt.configure(state='disabled')

    def lock(self,mode):
        self.busy=mode
        self.startbtn.configure(state='disabled' if mode else 'normal')
        self.search_box.configure(state='disabled' if mode else 'normal')
        if mode!='scan':
            self.activity.place_forget()
            self.meter.stop()
        self.big_tab.config(state='disabled' if mode=='clean' else 'normal')
        for b in (self.folderbtn,self.wholebtn,self.allbtn,self.clearbtn,self.reportbtn):b.configure(state='disabled' if mode else 'normal')
        if mode=='scan':self.folderbtn.configure(state='normal')
        self.kind.configure(state='disabled' if mode else 'readonly')
        self.scope.configure(state='disabled' if mode else 'readonly')
        self.scanbtn.configure(text='Stop' if mode else ('Scan folders again' if self.custom else 'Scan again'),command=self.stop if mode else self.scan,state='normal')
        self.update_count()
        self.details()

    def close(self):
        if self.large.recycling:
            self.large.recycle_stop=True
            return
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
        if self.busy:return
        if not self.roots:return self.folders()
        self.groups=[]
        self.search.set('')
        self.welcome.place_forget()
        if self.duplicate_panel.winfo_manager():self.dup_actions.pack(side='right')
        self.activity.place(relwidth=1,relheight=1)
        self.activity.lift()
        self.meter.config(mode='indeterminate',value=0)
        self.meter.start(22)
        self.stage.config(text='Finding files')
        self.scan_detail.config(text='Reading folders…')
        self.scan_stats.config(text='Preparing scan…')
        self.kind.current(0)
        self.scope.current(0)
        scope='Selected folders' if self.custom else 'Quick scan' if self.quick else 'Whole PC'
        paths=scope+'   •   '+'   •   '.join(map(str,self.roots))
        self.location.config(text=paths)
        self.activity_scope.config(text=paths)
        self.job=Scan(quick=self.quick)
        self.filter()
        self.lock('scan')
        self.note.config(text='Deep scan of selected folders and subfolders. All file types. Protected copies are review-only. Large videos may take time; Stop cancels between data chunks.')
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
        if self.busy=='scan':
            j=self.job
            elapsed=int(time.monotonic()-j.started)
            self.stage.config(text='Stopping…' if j.stop else j.phase)
            self.scan_stats.config(text=f'{j.count:,} files found    •    {len(j.groups):,} groups    •    {elapsed//60:02}:{elapsed%60:02}')
            self.scan_detail.config(text=j.status)
            if j.progress is not None:
                if str(self.meter['mode'])=='indeterminate':self.meter.stop()
                self.meter.config(mode='determinate',value=100*j.progress)
        elif self.busy and not self.job.stop:self.status.config(text=self.job.status)
        try:kind,data=self.events.get_nowait()
        except queue.Empty:pass
        else:
            self.lock(None)
            if self.next_roots is not None:
                self.quick=False
                self.roots,self.next_roots=self.next_roots,None
                self.custom=True
                self.scan()
            elif kind=='scan':
                if self.job.stop:
                    self.status.config(text='Scan stopped. No files moved.')
                    self.note.config(text='Use Scan again to start over.')
                else:
                    self.groups=self.job.groups
                    extras=[p for h,ps in self.groups for p in ps[1:]]
                    self.status.config(text=f'{self.job.count:,} files checked     •     {len(self.groups):,} groups     •     {len(extras):,} extra copies     •     {space(sum(p.size for p in extras))} total')
                    protected=sum(not p.safe for _,ps in self.groups for p in ps[1:])
                    self.note.config(text=f'Select filtered covers all matching pages. Protected copies: {protected:,}   •   Skipped: {self.job.skipped+self.job.links:,}   •   See Scan report.')
                    self.filter()
            elif kind=='clean':
                moved,problem=data
                count=len(moved)
                text=f'{count:,} copies moved to the Recycle Bin.'
                if problem:text+='\nStopped safely. Please review this file before retrying.\n'+problem
                elif self.job.stop:text+='\nStopped at your request.'
                text+='\n\nReview the Recycle Bin before emptying it to free disk space.'
                messagebox.showinfo('FileMatch',text,parent=self.r)
                # Keep the verified snapshot. Remove completed moves without
                # forcing a fresh disk scan. Cleanup rechecks every future pair.
                self.groups=[(h,remaining) for h,ps in self.groups if len(remaining:=[p for p in ps if p not in moved])>1]
                self.job=self.completed_scan
                self.job.groups=self.groups
                self.status.config(text=f'{len(self.groups):,} groups remaining   •   {count:,} copies moved')
                self.note.config(text='Results reflect the last scan and completed moves. Scan again to include other changes.')
                self.filter()
            else:
                self.status.config(text='Scan interrupted. Choose New scan to try again.')
                messagebox.showerror('Scan failed',data,parent=self.r)
        self.r.after(120,self.poll)

    def allowed(self,keeper,p):
        query=self.search.get().strip().casefold()
        if query and query not in str(p.path).casefold():return False
        if self.kind.current() and category(p)!=self.kind.get():return False
        scope=self.scope.current()
        if scope==1:return keeper.path.parent==p.path.parent
        if scope>=2:return p.path.drive.upper()==self.scope.get()[:2]
        return True

    def filter(self,focus=None):
        if self.search_timer:
            self.r.after_cancel(self.search_timer)
            self.search_timer=None
        self.thumbnail=None
        self.marked.clear()
        self.visible=[]
        kind=self.kind.get() if self.kind.current() else ''
        scope=self.scope.current()
        drive=self.scope.get()[:2]
        query=self.search.get().strip().casefold()
        number=0
        total=amount=0
        for i,(h,ps) in enumerate(self.groups):
            eligible=ps[1:]
            if query:eligible=[p for p in eligible if query in str(p.path).casefold()]
            if kind:eligible=[p for p in eligible if category(p)==kind]
            if scope==1:eligible=[p for p in eligible if ps[0].path.parent==p.path.parent]
            elif scope>=2:eligible=[p for p in eligible if p.path.drive.upper()==drive]
            if not eligible:continue
            if focus==i:number=len(self.visible)//100
            self.visible.append((i,eligible))
            total+=len(eligible)
            amount+=len(eligible)*ps[0].size
        self.totals.config(text=f'{total:,} extras  /  {space(amount)}')
        self.pic.configure(image='',text='No matches. Clear Find or change the filters.' if self.groups else 'No duplicate groups to display.')
        self.path.configure(text='')
        self.render_page(number,focus)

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
                current(p,for_scan=True)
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
            action='Keep' if not j else 'Review only' if not p.safe else 'Outside' if not self.allowed(ps[0],p) else '☑  Bin' if p in self.marked else '☐  Extra'
            date=datetime.fromtimestamp(p.sig[3]/1e9).strftime('%d %b %Y')
            self.files.item(str(j),values=(action,p.path.name,date,str(p.path.parent)),tags=(tag,))
        self.details()

    def selected(self):
        if self.current is not None and self.files.selection():
            return self.groups[self.current][1][int(self.files.selection()[0])]

    def details(self):
        p=self.selected()
        active=p and not self.busy
        allowed=active and p.safe and p!=self.groups[self.current][1][0] and self.allowed(self.groups[self.current][1][0],p)
        self.toggle.configure(state='normal' if allowed else 'disabled',text='Unselect copy' if p in self.marked else 'Select copy')
        self.keep.configure(state='normal' if active and p!=self.groups[self.current][1][0] else 'disabled')
        self.show.configure(state='normal' if active else 'disabled')
        self.path.config(text=(str(p.path)+('   •   Review only: protected or read-only location' if not p.safe else '')) if p else '')

    def click(self,e):
        if self.files.identify_column(e.x)=='#1' and self.files.identify_row(e.y):self.toggle_one()

    def toggle_one(self):
        if self.busy:return
        p=self.selected()
        if not p:return
        keeper=self.groups[self.current][1][0]
        if p==keeper or not p.safe or not self.allowed(keeper,p):return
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
        if swap and old.safe:marked.add(old)
        marked.intersection_update(q for _,group in self.groups for q in group[1:] if q.safe and self.allowed(group[0],q))
        self.filter(self.current)
        self.marked=marked
        self.update_count()

    def explore(self):
        import subprocess
        p=self.selected()
        if p:subprocess.Popen([str(Path(os.environ['SystemRoot'])/'explorer.exe'),'/select,',str(p.path)])

    def select_all(self):
        if self.busy:return
        if self.kind.current()!=0 or self.scope.current()!=0 or self.search.get():
            self.search.set('')
            self.kind.current(0)
            self.scope.current(0)
            self.filter(self.current)
        self.select_shown()

    def select_shown(self):
        if self.busy or self.search_timer:return
        self.marked={p for _,ps in self.visible for p in ps if p.safe}
        self.update_count()
        self.rows()

    def clear(self):
        self.marked.clear()
        self.update_count()
        self.rows()

    def update_count(self):
        for i,ps in self.page_rows:
            n=sum(p in self.marked for p in ps)
            self.list.set(str(i),'Picked',str(n) if n else '–')
        self.chosen.config(text=f'{len(self.marked):,} selected   •   {space(sum(p.size for p in self.marked))}')
        self.allbtn.config(state='normal' if not self.busy and self.groups else 'disabled')
        self.shownbtn.config(state='normal' if not self.busy and self.visible else 'disabled')
        self.go.config(state='normal' if self.marked and not self.busy else 'disabled')

    def confirm(self):
        if self.busy or not self.marked or self.search_timer:return
        plan=[(h,ps[0],p) for h,ps in self.groups for p in ps[1:] if p in self.marked and p.safe and self.allowed(ps[0],p)]
        if not plan or len(plan)!=len(self.marked):return
        total=space(sum(p.size for _,_,p in plan))
        prompt=f'Move {len(plan):,} extra copies ({total}) to the Windows Recycle Bin?\n\nView: {self.kind.get()} • {self.scope.get()}\nOne verified copy will stay in each group. Moving files can affect backups, projects or synced folders.\n\nReview the selected paths first. Continue?'
        if not messagebox.askyesno('Review your selection',prompt,default='no',icon='warning',parent=self.r):return
        self.completed_scan=self.job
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
            self.events.put(('clean',({p for _,_,p in plan[:done]},error)))
        threading.Thread(target=work,daemon=False).start()

if __name__=='__main__':
    ctypes.windll.user32.SetProcessDPIAware()
    app=tk.Tk()
    import sys
    Window(app,large_first='--large' in sys.argv)
    app.mainloop()

