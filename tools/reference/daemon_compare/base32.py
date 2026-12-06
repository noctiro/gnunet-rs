"""Canonical GNUnet Base32 for independent checks against normal programs."""

from base64 import b32encode


GNUNET_BASE32 = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RFC4648_BASE32 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
TO_RFC4648 = bytes.maketrans(GNUNET_BASE32, RFC4648_BASE32)
TO_GNUNET = bytes.maketrans(RFC4648_BASE32, GNUNET_BASE32)


def encode(data):
    return b32encode(data).rstrip(b"=").translate(TO_GNUNET)
