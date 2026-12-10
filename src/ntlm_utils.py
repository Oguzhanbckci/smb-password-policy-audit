"""
Saf Python (RFC 1320) MD4 ve Windows NTLM özeti (hash) + çevrimdışı kırılma süresi hesaplayıcı.
OpenSSL 3 legacy sağlayıcı bağımlılığı olmadan tüm platformlarda deterministik NTLM hash üretir.
"""

from __future__ import annotations

import struct


def _left_rotate(n: int, b: int) -> int:
    return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF


def md4_digest(data: bytes) -> bytes:
    """RFC 1320 standardına uygun saf Python MD4 özet fonksiyonu."""
    msg = bytearray(data)
    orig_len_bits = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[offset : offset + 64])
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        s1 = (3, 7, 11, 19)
        for i in range(16):
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            a = _left_rotate((a + f + x[i]) & 0xFFFFFFFF, s1[i % 4])
            a, b, c, d = d, a, b, c

        # Round 2
        s2 = (3, 5, 9, 13)
        order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for idx, k in enumerate(order2):
            f = (b & c) | (b & d) | (c & d)
            a = _left_rotate((a + f + x[k] + 0x5A827999) & 0xFFFFFFFF, s2[idx % 4])
            a, b, c, d = d, a, b, c

        # Round 3
        s3 = (3, 9, 11, 15)
        order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for idx, k in enumerate(order3):
            f = b ^ c ^ d
            a = _left_rotate((a + f + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s3[idx % 4])
            a, b, c, d = d, a, b, c

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def compute_ntlm_hash(password: str) -> str:
    """
    Windows SAM / Active Directory NTDS.dit içinde saklanan gerçek NTLM hash'ini hesaplar:
    NTLM(password) = MD4(UTF-16LE(password))
    Not: Tuzsuz (unsalted) olduğu için aynı parolayı kullanan tüm hesaplar aynı NTLM özetini üretir.
    """
    utf16le_bytes = password.encode("utf-16le")
    return md4_digest(utf16le_bytes).hex().upper()


def format_duration_tr(seconds: float) -> str:
    """Saniye cinsinden kırılma süresini insan tarafından okunabilir Türkçe birime çevirir."""
    if seconds < 0.001:
        return "< 1 milisaniye (Anında)"
    if seconds < 1:
        return f"{seconds * 1000:.0f} milisaniye"
    if seconds < 60:
        return f"{seconds:.1f} saniye"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} dakika"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} saat"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} gün"
    years = days / 365.25
    if years < 1_000_000:
        return f"{years:,.1f} yıl"
    return "> 1 milyon yıl"


def estimate_crack_times(
    effective_entropy_bits: float,
    in_blacklist: bool,
    ntlm_rate: float = 120_000_000_000,   # 120 GH/s (RTX 4090 NTLM)
    ntlmv2_rate: float = 2_500_000,       # 2.5 MH/s (RTX 4090 Net-NTLMv2)
) -> dict:
    """
    Etkin entropi bit değerine ve sözlük eşleşmesine göre:
    1) Çevrimdışı NTLM (SAM / NTDS.dit sızıntısı)
    2) Çevrimdışı Net-NTLMv2 (SMB ağ trafiği / Responder yakalaması)
    ortalama (%50 anahtar uzayı) kırılma sürelerini hesaplar.
    """
    if in_blacklist:
        # Sözlük ve hibrit maske saldırısında ilk 10 milyon aday içinde kırılır
        avg_guesses = 50_000.0
    else:
        capped_bits = min(max(effective_entropy_bits, 1.0), 128.0)
        # Ortalama kırılma beklentisi: 0.5 * 2^H
        avg_guesses = 0.5 * (2.0 ** capped_bits)

    ntlm_sec = avg_guesses / ntlm_rate
    ntlmv2_sec = avg_guesses / ntlmv2_rate

    if ntlm_sec < 60:
        resistance_tier = "ÇOK ZAYIF (Saniyeler İçinde)"
    elif ntlm_sec < 86_400:
        resistance_tier = "ZAYIF (Saatler İçinde)"
    elif ntlm_sec < 86_400 * 365:
        resistance_tier = "ORTA (Günler/Aylar)"
    else:
        resistance_tier = "GÜÇLÜ (Yıllar/Asırlar)"

    return {
        "estimated_guesses": round(avg_guesses, 1),
        "ntlm_crack_seconds": ntlm_sec,
        "ntlm_crack_display": format_duration_tr(ntlm_sec),
        "net_ntlmv2_crack_seconds": ntlmv2_sec,
        "net_ntlmv2_crack_display": format_duration_tr(ntlmv2_sec),
        "crack_resistance_tier": resistance_tier,
    }
