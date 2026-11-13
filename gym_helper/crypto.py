import base64
import hashlib
import secrets
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad


def encrypt_password(value, key):
    key = key.encode() if isinstance(key, str) else key
    alphabet = 'ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678'
    random_text = lambda n: ''.join(secrets.choice(alphabet) for _ in range(n))
    text = random_text(64) + value
    cipher = AES.new(key, AES.MODE_CBC, random_text(16).encode())
    return base64.b64encode(cipher.encrypt(pad(text.encode(), 16))).decode()


def encrypt_ecb(key, text):
    return base64.b64encode(AES.new(key.encode(), AES.MODE_ECB).encrypt(pad(text.encode(), 16))).decode()


def order_pin(x=0,y=0):
    return AES.new(b'c1h2i5n6g2o2k4a7',AES.MODE_CBC,b'C2H3I4N5G2O3K1E4').encrypt(pad(f'{int(x)},{int(y)}'.encode(),16)).hex()


def get_sign(path, params, timestamp):
    salt = 'c640ca392cd45fb3a55b00a63a86c618'
    raw = salt + path
    for key, value in sorted((params or {}).items()):
        if value is None or value == '' or isinstance(value, (dict, list)):
            continue
        raw += key + str(value)
    return hashlib.md5(f'{raw}{timestamp} {salt}'.encode()).hexdigest()
