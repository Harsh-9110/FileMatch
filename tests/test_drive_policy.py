import ctypes, runpy
from unittest.mock import patch
from types import SimpleNamespace

app=runpy.run_path('FileMatch.pyw')
class NativeCall:
    def __init__(self,fn):self.fn=fn
    def __call__(self,*args):return self.fn(*args)

closed=[]
bus=17
removable=0
success=True
hotplug=0
def descriptor(handle,code,query,size,output,length,used,overlapped):
    if code==0x2D0C14:
        data=bytearray(8); data[6]=hotplug
        ctypes.memmove(output,bytes(data),len(data)); used._obj.value=8
        return success
    data=bytearray(40)
    data[10]=removable
    data[28:32]=bus.to_bytes(4,'little')
    ctypes.memmove(output,bytes(data),len(data))
    used._obj.value=len(data)
    return success
kernel=SimpleNamespace(CreateFileW=NativeCall(lambda *args:123),DeviceIoControl=NativeCall(descriptor),CloseHandle=NativeCall(lambda h:closed.append(h) or 1))
with patch.object(ctypes.windll.kernel32,'GetDriveTypeW',return_value=3),patch.object(ctypes,'WinDLL',return_value=kernel):
    for bus in (3,8,10,11,16,17,18,19):assert app['internal_drive']('C:\\'),bus
    # External USB hard disks can also return DRIVE_FIXED.
    for bus in (0,4,6,7,9,12,13,14,15):assert not app['internal_drive']('D:\\'),bus
    bus=17; removable=1
    assert not app['internal_drive']('D:\\')
    removable=0; success=False
    assert not app['internal_drive']('D:\\')
    success=True; hotplug=1
    assert not app['internal_drive']('D:\\')
assert len(closed)==20,len(closed)
with patch.object(ctypes.windll.kernel32,'GetDriveTypeW',return_value=2):
    assert not app['internal_drive']('D:\\')
print('PASS internal disk detection, fixed-type USB exclusion, memory card/network exclusion and unverifiable-drive rejection')
