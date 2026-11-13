"""Authenticated, atomic local storage. Windows protects the master key with DPAPI."""
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
from Crypto.Cipher import AES


class _Blob(ctypes.Structure):
    _fields_ = [('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(value, decrypt=False):
    buffer = (ctypes.c_ubyte*len(value)).from_buffer_copy(value)
    source = _Blob(len(value),ctypes.cast(buffer,ctypes.POINTER(ctypes.c_ubyte)))
    result = _Blob()
    crypt = ctypes.WinDLL('crypt32',use_last_error=True)
    kernel = ctypes.WinDLL('kernel32',use_last_error=True)
    name = 'CryptUnprotectData' if decrypt else 'CryptProtectData'
    function = getattr(crypt,name)
    function.argtypes = [ctypes.POINTER(_Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(_Blob)]
    function.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not function(ctypes.byref(source),None,None,None,None,1,ctypes.byref(result)):
        raise OSError('无法使用当前 Windows 用户解密本地密钥' if decrypt else '无法保护本地加密密钥')
    try:
        return ctypes.string_at(result.pbData,result.cbData)
    finally:
        kernel.LocalFree(ctypes.cast(result.pbData,ctypes.c_void_p))


class Store:
    def __init__(self,directory):
        self.directory=Path(directory)
        self.directory.mkdir(parents=True,exist_ok=True,mode=0o700)
        self._mutex=threading.RLock()
        self._instance=open(self.directory/'instance.lock','a+b')
        if self._instance.tell()==0:
            self._instance.write(b'0');self._instance.flush()
        self._instance.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self._instance.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self._instance.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            self._instance.close()
            raise ValueError('同一数据目录已有预约助手运行，请先关闭旧程序') from None
        self.path=self.directory/'state.enc'
        key_path=self.directory/('master.dpapi' if os.name=='nt' else 'master.key')
        if key_path.exists():
            raw=key_path.read_bytes()
            self._key=_dpapi(raw,True) if os.name=='nt' else raw
        elif self.path.exists():
            raise ValueError('加密数据的密钥文件缺失，请恢复原数据目录，不会自动覆盖现有数据')
        else:
            self._key=secrets.token_bytes(32)
            self._atomic(key_path,_dpapi(self._key) if os.name=='nt' else self._key)
        if len(self._key)!=32:
            raise ValueError('本地加密密钥格式不正确')
        self.protection='Windows 用户保护 + AES-256-GCM' if os.name=='nt' else '本地私有密钥 + AES-256-GCM'
        self.session_secret=hmac.new(self._key,b'gyms-browser-session-v1',hashlib.sha256).digest()

    def _atomic(self,path,raw):
        temporary=path.with_name(path.name+'.'+secrets.token_hex(6)+'.tmp')
        try:
            fd=os.open(str(temporary),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            os.replace(temporary,path)
            if os.name!='nt':os.chmod(path,0o600)
        finally:
            temporary.unlink(missing_ok=True)

    def load(self):
        if not self.path.exists():return {'version':1,'accounts':[]}
        try:
            raw=self.path.read_bytes()
            if not raw.startswith(b'NJUGYM1') or len(raw)<35:raise ValueError()
            cipher=AES.new(self._key,AES.MODE_GCM,nonce=raw[7:19])
            cipher.update(b'NJUGYM1')
            value=json.loads(cipher.decrypt_and_verify(raw[35:],raw[19:35]).decode('utf-8'))
            if value.get('version')!=1 or not isinstance(value.get('accounts'),list):raise ValueError()
            return value
        except (ValueError,KeyError,UnicodeError):
            raise ValueError('本地数据无法解密或已损坏，请保留原数据和密钥文件后恢复备份') from None

    def save(self,snapshot):
        with self._mutex:
            value=snapshot()
            raw=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf-8')
            nonce=secrets.token_bytes(12)
            cipher=AES.new(self._key,AES.MODE_GCM,nonce=nonce)
            cipher.update(b'NJUGYM1')
            encrypted,tag=cipher.encrypt_and_digest(raw)
            self._atomic(self.path,b'NJUGYM1'+nonce+tag+encrypted)

    def close(self):
        with self._mutex:
            if self._instance.closed:return
            if os.name=='nt':
                import msvcrt
                self._instance.seek(0)
                msvcrt.locking(self._instance.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(self._instance.fileno(),fcntl.LOCK_UN)
            self._instance.close()
