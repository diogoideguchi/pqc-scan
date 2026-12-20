import hashlib

CIPHER_MODE = "AES-128-GCM"
KMS_ALGO = "RSAES_OAEP_SHA_256"


def legacy_digests(data: bytes):
    h1 = hashlib.md5(data).hexdigest()
    h2 = hashlib.sha1(data).hexdigest()
    return h1, h2
