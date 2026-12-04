#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""tls_audit.py - audit which TLS protocols, ciphers and key-exchange groups a server
accepts, and grade them against a post-quantum hardening profile.

Pure Python standard library, no OpenSSL binary needed: probes are hand-built
ClientHellos, so it runs the same on Linux, macOS and Windows (Python 3.9+).

How it works: for each candidate (protocol, cipher, group) it sends a ClientHello
offering only that candidate and reads the ServerHello / HelloRetryRequest / alert.
Key-exchange groups (incl. ML-KEM) are tested with an *empty* key_share, so a
server that supports the group answers with a HelloRetryRequest naming it - no PQ
crypto is needed on this side.

Targets are URLs (https://host[:port]), host[:port], or paths to CSV files.
CSV: either a header row with any of  target|url|host, port, sni, connect, profile
     or headerless rows of  target[,sni[,connect]]
"connect" lets you test an origin directly (e.g. behind Cloudflare) while
still sending the real hostname as SNI.

Exit status: 0 all targets pass, 1 a target failed policy, 2 a target was unreachable.
"""
import argparse
import csv
import datetime
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import warnings
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

__version__ = "1.0"

# --------------------------------------------------------------------------- tables

PROTOCOLS = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

TLS13_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC0B4: "TLS_SHA256_SHA256",   # RFC 9150 integrity-only (no encryption!)
    0xC0B5: "TLS_SHA384_SHA384",
}

GROUPS = {
    0x0013: "secp192r1", 0x0015: "secp224r1", 0x0016: "secp256k1",
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001A: "brainpoolP256r1", 0x001B: "brainpoolP384r1", 0x001C: "brainpoolP512r1",
    0x001D: "x25519", 0x001E: "x448",
    0x001F: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13", 0x0021: "brainpoolP512r1tls13",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",   # pre-standard, deprecated
}
GROUP_IDS = {v: k for k, v in GROUPS.items()}
PQ_GROUPS = {"MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768",
             "SecP384r1MLKEM1024", "X25519Kyber768Draft00"}
TLS12_GROUPS = [g for g in GROUPS if g < 0x001F]          # classical EC curves usable in TLS 1.2
BROWSER_GROUPS = [0x11EC, 0x001D, 0x0017, 0x0018]          # what a current browser offers
CLASSICAL_FIRST = [0x001D, 0x0017, 0x0018, 0x11EC, 0x11EB, 0x11ED, 0x0202]

SIGALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A,
           0x080B, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0203, 0x0201, 0x0402, 0x0202]

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          86: "inappropriate_fallback", 109: "missing_extension", 110: "unsupported_extension",
          112: "unrecognized_name", 120: "no_application_protocol"}

# TLS <= 1.2 cipher suites: code -> (IANA name, OpenSSL name)
CIPHERS = {
    # legacy suites modern OpenSSL no longer lists
    0x0001: ("TLS_RSA_WITH_NULL_MD5", "NULL-MD5"),
    0x0002: ("TLS_RSA_WITH_NULL_SHA", "NULL-SHA"),
    0x0003: ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5"),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5"),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA"),
    0x0006: ("TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", "EXP-RC2-CBC-MD5"),
    0x0007: ("TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA-CBC-SHA"),
    0x0008: ("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DES-CBC-SHA"),
    0x0009: ("TLS_RSA_WITH_DES_CBC_SHA", "DES-CBC-SHA"),
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA"),
    0x0013: ("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "DHE-DSS-DES-CBC3-SHA"),
    0x0015: ("TLS_DHE_RSA_WITH_DES_CBC_SHA", "DHE-RSA-DES-CBC-SHA"),
    0x0016: ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE-RSA-DES-CBC3-SHA"),
    0x0018: ("TLS_DH_anon_WITH_RC4_128_MD5", "ADH-RC4-MD5"),
    0x001B: ("TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", "ADH-DES-CBC3-SHA"),
    0xC007: ("TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "ECDHE-ECDSA-RC4-SHA"),
    0xC008: ("TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-ECDSA-DES-CBC3-SHA"),
    0xC011: ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE-RSA-RC4-SHA"),
    0xC012: ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-RSA-DES-CBC3-SHA"),
    # generated from: openssl ciphers -stdname -V 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"),
    0x00A3: ("TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "DHE-DSS-AES256-GCM-SHA384"),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384"),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305"),
    0xCCAA: ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305"),
    0xC0AD: ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM"),
    0xC09F: ("TLS_DHE_RSA_WITH_AES_256_CCM", "DHE-RSA-AES256-CCM"),
    0xC05D: ("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ECDSA-ARIA256-GCM-SHA384"),
    0xC061: ("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ARIA256-GCM-SHA384"),
    0xC057: ("TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", "DHE-DSS-ARIA256-GCM-SHA384"),
    0xC053: ("TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE-RSA-ARIA256-GCM-SHA384"),
    0x00A7: ("TLS_DH_anon_WITH_AES_256_GCM_SHA384", "ADH-AES256-GCM-SHA384"),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"),
    0x00A2: ("TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "DHE-DSS-AES128-GCM-SHA256"),
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256"),
    0xC0AC: ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM"),
    0xC09E: ("TLS_DHE_RSA_WITH_AES_128_CCM", "DHE-RSA-AES128-CCM"),
    0xC05C: ("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ECDSA-ARIA128-GCM-SHA256"),
    0xC060: ("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ARIA128-GCM-SHA256"),
    0xC056: ("TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", "DHE-DSS-ARIA128-GCM-SHA256"),
    0xC052: ("TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE-RSA-ARIA128-GCM-SHA256"),
    0x00A6: ("TLS_DH_anon_WITH_AES_128_GCM_SHA256", "ADH-AES128-GCM-SHA256"),
    0xC0AF: ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE-ECDSA-AES256-CCM8"),
    0xC0AE: ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE-ECDSA-AES128-CCM8"),
    0xC0A3: ("TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE-RSA-AES256-CCM8"),
    0xC0A2: ("TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE-RSA-AES128-CCM8"),
    0xC024: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384"),
    0x006B: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256"),
    0x006A: ("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "DHE-DSS-AES256-SHA256"),
    0xC073: ("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-ECDSA-CAMELLIA256-SHA384"),
    0xC077: ("TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-RSA-CAMELLIA256-SHA384"),
    0x00C4: ("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DHE-RSA-CAMELLIA256-SHA256"),
    0x00C3: ("TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", "DHE-DSS-CAMELLIA256-SHA256"),
    0x006D: ("TLS_DH_anon_WITH_AES_256_CBC_SHA256", "ADH-AES256-SHA256"),
    0x00C5: ("TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", "ADH-CAMELLIA256-SHA256"),
    0xC023: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256"),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256"),
    0x0067: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256"),
    0x0040: ("TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "DHE-DSS-AES128-SHA256"),
    0xC072: ("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-ECDSA-CAMELLIA128-SHA256"),
    0xC076: ("TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-RSA-CAMELLIA128-SHA256"),
    0x00BE: ("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DHE-RSA-CAMELLIA128-SHA256"),
    0x00BD: ("TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", "DHE-DSS-CAMELLIA128-SHA256"),
    0x006C: ("TLS_DH_anon_WITH_AES_128_CBC_SHA256", "ADH-AES128-SHA256"),
    0x00BF: ("TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", "ADH-CAMELLIA128-SHA256"),
    0xC00A: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA"),
    0x0039: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA"),
    0x0038: ("TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "DHE-DSS-AES256-SHA"),
    0x0088: ("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE-RSA-CAMELLIA256-SHA"),
    0x0087: ("TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", "DHE-DSS-CAMELLIA256-SHA"),
    0xC019: ("TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "AECDH-AES256-SHA"),
    0x003A: ("TLS_DH_anon_WITH_AES_256_CBC_SHA", "ADH-AES256-SHA"),
    0x0089: ("TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", "ADH-CAMELLIA256-SHA"),
    0xC009: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"),
    0x0033: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA"),
    0x0032: ("TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "DHE-DSS-AES128-SHA"),
    0x0045: ("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE-RSA-CAMELLIA128-SHA"),
    0x0044: ("TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", "DHE-DSS-CAMELLIA128-SHA"),
    0xC018: ("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "AECDH-AES128-SHA"),
    0x0034: ("TLS_DH_anon_WITH_AES_128_CBC_SHA", "ADH-AES128-SHA"),
    0x0046: ("TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", "ADH-CAMELLIA128-SHA"),
    0x00AD: ("TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", "RSA-PSK-AES256-GCM-SHA384"),
    0x00AB: ("TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "DHE-PSK-AES256-GCM-SHA384"),
    0xCCAE: ("TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "RSA-PSK-CHACHA20-POLY1305"),
    0xCCAD: ("TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "DHE-PSK-CHACHA20-POLY1305"),
    0xCCAC: ("TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-PSK-CHACHA20-POLY1305"),
    0xC0A7: ("TLS_DHE_PSK_WITH_AES_256_CCM", "DHE-PSK-AES256-CCM"),
    0xC06F: ("TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384", "RSA-PSK-ARIA256-GCM-SHA384"),
    0xC06D: ("TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384", "DHE-PSK-ARIA256-GCM-SHA384"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384"),
    0xC09D: ("TLS_RSA_WITH_AES_256_CCM", "AES256-CCM"),
    0xC051: ("TLS_RSA_WITH_ARIA_256_GCM_SHA384", "ARIA256-GCM-SHA384"),
    0x00A9: ("TLS_PSK_WITH_AES_256_GCM_SHA384", "PSK-AES256-GCM-SHA384"),
    0xCCAB: ("TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "PSK-CHACHA20-POLY1305"),
    0xC0A5: ("TLS_PSK_WITH_AES_256_CCM", "PSK-AES256-CCM"),
    0xC06B: ("TLS_PSK_WITH_ARIA_256_GCM_SHA384", "PSK-ARIA256-GCM-SHA384"),
    0x00AC: ("TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "RSA-PSK-AES128-GCM-SHA256"),
    0x00AA: ("TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "DHE-PSK-AES128-GCM-SHA256"),
    0xC0A6: ("TLS_DHE_PSK_WITH_AES_128_CCM", "DHE-PSK-AES128-CCM"),
    0xC06E: ("TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256", "RSA-PSK-ARIA128-GCM-SHA256"),
    0xC06C: ("TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", "DHE-PSK-ARIA128-GCM-SHA256"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256"),
    0xC09C: ("TLS_RSA_WITH_AES_128_CCM", "AES128-CCM"),
    0xC050: ("TLS_RSA_WITH_ARIA_128_GCM_SHA256", "ARIA128-GCM-SHA256"),
    0x00A8: ("TLS_PSK_WITH_AES_128_GCM_SHA256", "PSK-AES128-GCM-SHA256"),
    0xC0A4: ("TLS_PSK_WITH_AES_128_CCM", "PSK-AES128-CCM"),
    0xC06A: ("TLS_PSK_WITH_ARIA_128_GCM_SHA256", "PSK-ARIA128-GCM-SHA256"),
    0xC0AB: ("TLS_PSK_DHE_WITH_AES_256_CCM_8", "DHE-PSK-AES256-CCM8"),
    0xC0AA: ("TLS_PSK_DHE_WITH_AES_128_CCM_8", "DHE-PSK-AES128-CCM8"),
    0xC0A1: ("TLS_RSA_WITH_AES_256_CCM_8", "AES256-CCM8"),
    0xC0A0: ("TLS_RSA_WITH_AES_128_CCM_8", "AES128-CCM8"),
    0xC0A9: ("TLS_PSK_WITH_AES_256_CCM_8", "PSK-AES256-CCM8"),
    0xC0A8: ("TLS_PSK_WITH_AES_128_CCM_8", "PSK-AES128-CCM8"),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256"),
    0x00C0: ("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "CAMELLIA256-SHA256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256"),
    0x00BA: ("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "CAMELLIA128-SHA256"),
    0xC038: ("TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "ECDHE-PSK-AES256-CBC-SHA384"),
    0xC036: ("TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "ECDHE-PSK-AES256-CBC-SHA"),
    0xC022: ("TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA", "SRP-DSS-AES-256-CBC-SHA"),
    0xC021: ("TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", "SRP-RSA-AES-256-CBC-SHA"),
    0xC020: ("TLS_SRP_SHA_WITH_AES_256_CBC_SHA", "SRP-AES-256-CBC-SHA"),
    0x00B7: ("TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", "RSA-PSK-AES256-CBC-SHA384"),
    0x00B3: ("TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", "DHE-PSK-AES256-CBC-SHA384"),
    0x0095: ("TLS_RSA_PSK_WITH_AES_256_CBC_SHA", "RSA-PSK-AES256-CBC-SHA"),
    0x0091: ("TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "DHE-PSK-AES256-CBC-SHA"),
    0xC09B: ("TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-PSK-CAMELLIA256-SHA384"),
    0xC099: ("TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384", "RSA-PSK-CAMELLIA256-SHA384"),
    0xC097: ("TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "DHE-PSK-CAMELLIA256-SHA384"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA"),
    0x0084: ("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "CAMELLIA256-SHA"),
    0x00AF: ("TLS_PSK_WITH_AES_256_CBC_SHA384", "PSK-AES256-CBC-SHA384"),
    0x008D: ("TLS_PSK_WITH_AES_256_CBC_SHA", "PSK-AES256-CBC-SHA"),
    0xC095: ("TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384", "PSK-CAMELLIA256-SHA384"),
    0xC037: ("TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "ECDHE-PSK-AES128-CBC-SHA256"),
    0xC035: ("TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "ECDHE-PSK-AES128-CBC-SHA"),
    0xC01F: ("TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA", "SRP-DSS-AES-128-CBC-SHA"),
    0xC01E: ("TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", "SRP-RSA-AES-128-CBC-SHA"),
    0xC01D: ("TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "SRP-AES-128-CBC-SHA"),
    0x00B6: ("TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "RSA-PSK-AES128-CBC-SHA256"),
    0x00B2: ("TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "DHE-PSK-AES128-CBC-SHA256"),
    0x0094: ("TLS_RSA_PSK_WITH_AES_128_CBC_SHA", "RSA-PSK-AES128-CBC-SHA"),
    0x0090: ("TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "DHE-PSK-AES128-CBC-SHA"),
    0xC09A: ("TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-PSK-CAMELLIA128-SHA256"),
    0xC098: ("TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256", "RSA-PSK-CAMELLIA128-SHA256"),
    0xC096: ("TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "DHE-PSK-CAMELLIA128-SHA256"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"),
    0x0041: ("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "CAMELLIA128-SHA"),
    0x00AE: ("TLS_PSK_WITH_AES_128_CBC_SHA256", "PSK-AES128-CBC-SHA256"),
    0x008C: ("TLS_PSK_WITH_AES_128_CBC_SHA", "PSK-AES128-CBC-SHA"),
    0xC094: ("TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256", "PSK-CAMELLIA128-SHA256"),
    0xC006: ("TLS_ECDHE_ECDSA_WITH_NULL_SHA", "ECDHE-ECDSA-NULL-SHA"),
    0xC010: ("TLS_ECDHE_RSA_WITH_NULL_SHA", "ECDHE-RSA-NULL-SHA"),
    0xC015: ("TLS_ECDH_anon_WITH_NULL_SHA", "AECDH-NULL-SHA"),
    0x003B: ("TLS_RSA_WITH_NULL_SHA256", "NULL-SHA256"),
    0xC03B: ("TLS_ECDHE_PSK_WITH_NULL_SHA384", "ECDHE-PSK-NULL-SHA384"),
    0xC03A: ("TLS_ECDHE_PSK_WITH_NULL_SHA256", "ECDHE-PSK-NULL-SHA256"),
    0xC039: ("TLS_ECDHE_PSK_WITH_NULL_SHA", "ECDHE-PSK-NULL-SHA"),
    0x00B9: ("TLS_RSA_PSK_WITH_NULL_SHA384", "RSA-PSK-NULL-SHA384"),
    0x00B8: ("TLS_RSA_PSK_WITH_NULL_SHA256", "RSA-PSK-NULL-SHA256"),
    0x00B5: ("TLS_DHE_PSK_WITH_NULL_SHA384", "DHE-PSK-NULL-SHA384"),
    0x00B4: ("TLS_DHE_PSK_WITH_NULL_SHA256", "DHE-PSK-NULL-SHA256"),
    0x002E: ("TLS_RSA_PSK_WITH_NULL_SHA", "RSA-PSK-NULL-SHA"),
    0x002D: ("TLS_DHE_PSK_WITH_NULL_SHA", "DHE-PSK-NULL-SHA"),
    0x0002: ("TLS_RSA_WITH_NULL_SHA", "NULL-SHA"),
    0x0001: ("TLS_RSA_WITH_NULL_MD5", "NULL-MD5"),
    0x00B1: ("TLS_PSK_WITH_NULL_SHA384", "PSK-NULL-SHA384"),
    0x00B0: ("TLS_PSK_WITH_NULL_SHA256", "PSK-NULL-SHA256"),
    0x002C: ("TLS_PSK_WITH_NULL_SHA", "PSK-NULL-SHA"),
}
CIPHER_BY_NAME = {}
for _code, (_iana, _ossl) in CIPHERS.items():
    CIPHER_BY_NAME[_iana] = CIPHER_BY_NAME[_ossl] = _code

# --------------------------------------------------------------------------- policy profiles

_PQ_HYBRID = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
_CLASSICAL_FALLBACK = ["x25519", "secp256r1", "secp384r1"]

PROFILES = {
    # Mozilla-"intermediate" + PQ: TLS 1.2 kept for old clients, ECDHE + AEAD only.
    "compat": {
        "protocols": ["TLSv1.2", "TLSv1.3"],
        "tls13_suites": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"],
        "tls12_ciphers": ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
                          "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
                          "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"],
        "groups": _PQ_HYBRID + ["MLKEM1024"] + _CLASSICAL_FALLBACK,
        "groups_tolerated": ["X25519Kyber768Draft00"],
        "groups_required_any": _PQ_HYBRID + ["MLKEM1024"],
        "default_group_pq": True,
        "cert_key_algs": ["EC", "Ed25519", "RSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "cert_rsa_min_bits": 2048, "cert_ec_min_bits": 256, "cert_enforce": False,
    },
    # Recommended for public webservers: TLS 1.3 only, AEAD only, hybrid PQ key
    # exchange preferred, classical ECDHE only as a fallback for old clients.
    # TLS_AES_128_GCM_SHA256 is allowed: it is RFC 8446 mandatory-to-implement and
    # AES-128 is NIST PQC security category 1. AES-256-only is a CNSA 2.0 rule (cnsa2).
    "hardened": {
        "protocols": ["TLSv1.3"],
        "tls13_suites": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"],
        "tls12_ciphers": [],
        "groups": _PQ_HYBRID + ["MLKEM1024"] + _CLASSICAL_FALLBACK,
        "groups_tolerated": ["X25519Kyber768Draft00"],
        "groups_required_any": _PQ_HYBRID + ["MLKEM1024"],
        "default_group_pq": True,
        "cert_key_algs": ["EC", "Ed25519", "RSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "cert_rsa_min_bits": 3072, "cert_ec_min_bits": 256,
        "cert_enforce": False,   # public CAs don't issue ML-DSA certs yet -> warnings only
    },
    # CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile). Internal/NSS use only:
    # mainstream browsers cannot connect to a server configured like this.
    "cnsa2": {
        "protocols": ["TLSv1.3"],
        "tls13_suites": ["TLS_AES_256_GCM_SHA384"],
        "tls12_ciphers": [],
        "groups": ["MLKEM1024"],
        "groups_required_any": ["MLKEM1024"],
        "default_group_pq": True,
        "cert_key_algs": ["ML-DSA-87"],
        "cert_enforce": True,
    },
}

# --------------------------------------------------------------------------- wire format

def u8(n): return struct.pack("!B", n)
def u16(n): return struct.pack("!H", n)
def u24(n): return struct.pack("!I", n)[1:]
def vec(data, lenbytes): return (u8, u16, u24)[lenbytes - 1](len(data)) + data
def ext(t, data): return u16(t) + u16(len(data)) + data


def client_hello(version, ciphers, sni, groups):
    tls13 = version == 0x0304
    exts = b""
    if sni:
        exts += ext(0, vec(b"\x00" + vec(sni.encode("idna"), 2), 2))
    if version >= 0x0301:
        if groups:
            exts += ext(10, vec(b"".join(u16(g) for g in groups), 2))
        exts += ext(11, vec(b"\x00", 1))                         # ec_point_formats: uncompressed
        exts += ext(13, vec(b"".join(u16(s) for s in SIGALGS), 2))
        exts += ext(23, b"")                                     # extended_master_secret
        exts += ext(0xFF01, b"\x00")                             # renegotiation_info
        if tls13:
            exts += ext(43, vec(u16(0x0304), 1))                 # supported_versions: 1.3 only
            exts += ext(45, vec(b"\x01", 1))                     # psk_key_exchange_modes
            exts += ext(51, vec(b"", 2))                         # key_share: empty -> forces HRR
    body = (u16(0x0303 if tls13 else version) + os.urandom(32) + vec(os.urandom(32), 1)
            + vec(b"".join(u16(c) for c in ciphers), 2) + vec(b"\x00", 1)
            + (vec(exts, 2) if exts else b""))
    hs = b"\x01" + u24(len(body)) + body
    return b"\x16" + u16(min(version, 0x0301)) + vec(hs, 2)


def parse_server_hello(body):
    legacy, = struct.unpack("!H", body[0:2])
    random = body[2:34]
    p = 35 + body[34]
    cipher, = struct.unpack("!H", body[p:p + 2])
    p += 3
    sh = {"version": legacy, "cipher": cipher, "hrr": random == HRR_RANDOM, "group": None}
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            t, ln = struct.unpack("!HH", body[p:p + 4])
            data = body[p + 4:p + 4 + ln]
            if t == 43 and ln >= 2:
                sh["version"], = struct.unpack("!H", data[:2])
            elif t == 51 and ln >= 2:
                sh["group"], = struct.unpack("!H", data[:2])
            p += 4 + ln
    return sh


class ConnectError(Exception):
    pass


# --------------------------------------------------------------------------- target

class Target:
    def __init__(self, host, port=443, sni=None, connect=None, profile=None, label=None):
        self.host, self.port, self.connect, self.profile = host, port, connect, profile
        self.sni = sni if sni is not None else (None if is_ip(host) else host)
        self.label = label or f"{host}:{port}"
        self.timeout = 8.0

    def _recv_exact(self, s, n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def hello(self, version, ciphers, groups, want=(2,)):
        """Send a ClientHello; return dict(state=accepted|rejected, sh=..., msgs={type: body})."""
        try:
            s = socket.create_connection((self.connect or self.host, self.port), timeout=self.timeout)
        except OSError as e:
            raise ConnectError(str(e))
        msgs, hs = {}, b""
        try:
            s.sendall(client_hello(version, ciphers, self.sni, groups))
            while len(hs) < 512 * 1024:
                ctype, _, ln = struct.unpack("!BHH", self._recv_exact(s, 5))
                payload = self._recv_exact(s, ln)
                if ctype == 21:
                    desc = payload[1] if len(payload) > 1 else -1
                    return {"state": "rejected", "reason": "alert " + ALERTS.get(desc, str(desc))}
                if ctype != 22:
                    continue
                hs += payload
                while len(hs) >= 4:
                    mlen = struct.unpack("!I", b"\x00" + hs[1:4])[0]
                    if len(hs) < 4 + mlen:
                        break
                    msgs[hs[0]] = hs[4:4 + mlen]
                    hs = hs[4 + mlen:]
                if any(w in msgs for w in want) or (2 in msgs and parse_server_hello(msgs[2])["hrr"]):
                    sh = parse_server_hello(msgs[2]) if 2 in msgs else None
                    return {"state": "accepted", "sh": sh, "msgs": msgs}
            return {"state": "rejected", "reason": "oversized response"}
        except socket.timeout:
            return {"state": "rejected", "reason": "timeout"}
        except (EOFError, ConnectionError, OSError) as e:
            return {"state": "rejected", "reason": "connection closed" if isinstance(e, EOFError) else str(e)}
        except (struct.error, IndexError):
            return {"state": "rejected", "reason": "unparseable response"}
        finally:
            s.close()


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- probes

def probe_protocol(t, v):
    if v == 0x0304:
        r = t.hello(v, list(TLS13_SUITES), list(GROUPS))
    else:
        r = t.hello(v, list(CIPHERS), TLS12_GROUPS if v >= 0x0301 else None)
    ok = r["state"] == "accepted" and r["sh"] and r["sh"]["version"] == v
    return {"accepted": ok, "reason": r.get("reason") or ("" if ok else "server chose another version")}


def enum_ciphers(t, v):
    """Offer everything, remove whatever the server picks, repeat."""
    remaining, found = list(CIPHERS), []
    for _ in range(len(CIPHERS)):
        r = t.hello(v, remaining, TLS12_GROUPS)
        if r["state"] != "accepted" or not r["sh"] or r["sh"]["version"] != v:
            break
        c = r["sh"]["cipher"]
        if c not in remaining:
            break
        found.append(c)
        remaining.remove(c)
    order = None
    if len(found) >= 2:
        a, b = found[0], found[-1]
        ra, rb = t.hello(v, [a, b], TLS12_GROUPS), t.hello(v, [b, a], TLS12_GROUPS)
        if ra.get("sh") and rb.get("sh"):
            order = "server" if ra["sh"]["cipher"] == rb["sh"]["cipher"] else "client"
    return [CIPHERS[c][1] for c in found], order


def probe_tls13_suite(t, code):
    r = t.hello(0x0304, [code], list(GROUPS))
    return r["state"] == "accepted" and r["sh"] and r["sh"]["version"] == 0x0304 and r["sh"]["cipher"] == code


def probe_tls13_group(t, gid):
    r = t.hello(0x0304, list(TLS13_SUITES), [gid])
    return r["state"] == "accepted" and r["sh"] and r["sh"]["version"] == 0x0304 and r["sh"]["group"] == gid


def tls12_selected_group(t, groups):
    ecdhe = [c for c, (iana, _) in CIPHERS.items() if "_ECDHE_" in iana]
    r = t.hello(0x0303, ecdhe, groups, want=(12, 14))
    ske = r.get("msgs", {}).get(12)
    if r["state"] == "accepted" and r["sh"] and r["sh"]["version"] == 0x0303 and ske and ske[0] == 3:
        return struct.unpack("!H", ske[1:3])[0], CIPHERS.get(r["sh"]["cipher"], ("?", "?"))[1]
    return None, None


def tls13_choice(t, groups, suites=(0x1301, 0x1302, 0x1303)):
    r = t.hello(0x0304, list(suites), groups)
    if r["state"] == "accepted" and r["sh"] and r["sh"]["version"] == 0x0304:
        return r["sh"]["group"], TLS13_SUITES.get(r["sh"]["cipher"])
    return None, None


# --------------------------------------------------------------------------- certificate (DER)

OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448", "1.2.840.113549.1.1.10": "RSA-PSS",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.1.5": "sha1WithRSA", "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA", "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.2.840.10045.4.1": "ecdsa-with-SHA1",
}
CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384),
          "1.3.132.0.35": ("P-521", 521), "1.3.132.0.10": ("secp256k1", 256)}


def der(buf, i=0):
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def der_seq(buf):
    i, out = 0, []
    while i < len(buf):
        tag, val, i = der(buf, i)
        out.append((tag, val))
    return out


def oid(b):
    parts = [b[0] // 40, b[0] % 40]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def parse_cert(data):
    _, cert, _ = der(data)
    tbs = der_seq(der_seq(cert)[0][1])
    if tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    _, sigalg, issuer, validity, subject, spki = tbs[:6]
    info = {"sig_alg": OIDS.get(oid(der_seq(sigalg[1])[0][1]), oid(der_seq(sigalg[1])[0][1]))}
    nb, na = der_seq(validity[1])
    t = na[1].decode()
    fmt = "%y%m%d%H%M%SZ" if na[0] == 0x17 else "%Y%m%d%H%M%SZ"
    exp = datetime.datetime.strptime(t, fmt).replace(tzinfo=datetime.timezone.utc)
    info["not_after"] = exp.strftime("%Y-%m-%d")
    info["days_left"] = (exp - datetime.datetime.now(datetime.timezone.utc)).days
    for _, rdn in der_seq(subject[1]):
        for _, atv in der_seq(rdn):
            a = der_seq(atv)
            if oid(a[0][1]) == "2.5.4.3":
                info["subject_cn"] = a[1][1].decode(errors="replace")
    alg_seq, bits = der_seq(spki[1])
    alg = der_seq(alg_seq[1])
    a_oid = oid(alg[0][1])
    info["key_alg"] = OIDS.get(a_oid, a_oid)
    if info["key_alg"] in ("RSA", "RSA-PSS"):
        modulus = der_seq(der(bits[1][1:])[1])[0][1]
        info["key_bits"] = int.from_bytes(modulus, "big").bit_length()
    elif info["key_alg"] == "EC" and len(alg) > 1:
        curve, size = CURVES.get(oid(alg[1][1]), (oid(alg[1][1]), 0))
        info["curve"], info["key_bits"] = curve, size
    return info


def fetch_cert(t):
    def grab(ctx):
        with socket.create_connection((t.connect or t.host, t.port), timeout=t.timeout) as s:
            with ctx.wrap_socket(s, server_hostname=t.sni) as ss:
                return ss.getpeercert(binary_form=True)

    verify = "ok" if t.sni else "not checked (no hostname)"
    try:
        if not t.sni:
            raise ssl.SSLCertVerificationError()
        der_bytes = grab(ssl.create_default_context())
    except ssl.SSLCertVerificationError as e:
        if t.sni:
            verify = getattr(e, "verify_message", None) or str(e)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                pass
        try:
            der_bytes = grab(ctx)
        except (OSError, ssl.SSLError) as e2:
            return {"error": str(e2)}
    except (OSError, ssl.SSLError) as e:
        return {"error": str(e)}
    try:
        info = parse_cert(der_bytes)
    except Exception as e:  # malformed / unexpected DER
        info = {"error": f"could not parse certificate: {e}"}
    info["verify"] = verify
    return info


# --------------------------------------------------------------------------- audit

def audit(t, workers):
    res = {"target": t.label, "host": t.host, "port": t.port, "sni": t.sni, "connect": t.connect}
    try:
        socket.create_connection((t.connect or t.host, t.port), timeout=t.timeout).close()
    except OSError as e:
        res["error"] = f"cannot connect: {e}"
        return res

    with ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            pf = {v: pool.submit(probe_protocol, t, v) for v in PROTOCOLS}
            res["protocols"] = {PROTOCOLS[v]: f.result()["accepted"] for v, f in pf.items()}
            has13, has12 = res["protocols"]["TLSv1.3"], res["protocols"]["TLSv1.2"]

            enum = {PROTOCOLS[v]: pool.submit(enum_ciphers, t, v)
                    for v in (0x0300, 0x0301, 0x0302, 0x0303) if res["protocols"][PROTOCOLS[v]]}
            s13 = {c: pool.submit(probe_tls13_suite, t, c) for c in TLS13_SUITES} if has13 else {}
            g13 = {g: pool.submit(probe_tls13_group, t, g) for g in GROUPS} if has13 else {}
            g12 = {g: pool.submit(tls12_selected_group, t, [g]) for g in TLS12_GROUPS} if has12 else {}
            dflt = pool.submit(tls13_choice, t, BROWSER_GROUPS) if has13 else \
                pool.submit(tls12_selected_group, t, [0x001D, 0x0017, 0x0018]) if has12 else None
            pref = pool.submit(tls13_choice, t, CLASSICAL_FIRST) if has13 else None
            cert = pool.submit(fetch_cert, t)

            res["ciphers"] = {}
            res["cipher_order"] = None
            for p, f in enum.items():
                res["ciphers"][p], order = f.result()
                if p == "TLSv1.2":
                    res["cipher_order"] = order
            res["tls13_suites"] = [TLS13_SUITES[c] for c, f in s13.items() if f.result()]
            res["groups_tls13"] = [GROUPS[g] for g, f in g13.items() if f.result()]
            res["groups_tls12"] = [GROUPS[g] for g, f in g12.items() if f.result()[0] == g]
            res["groups"] = list(dict.fromkeys(res["groups_tls13"] + res["groups_tls12"]))
            res["groups_pq"] = [g for g in res["groups"] if g in PQ_GROUPS]
            if dflt:
                g, c = dflt.result()
                res["default"] = {"protocol": "TLSv1.3" if has13 else "TLSv1.2",
                                  "cipher": c, "group": GROUPS.get(g, g)}
            if pref:
                g, _ = pref.result()
                res["server_prefers_pq"] = GROUPS.get(g) in PQ_GROUPS if g else None
            res["cert"] = cert.result()
        except ConnectError as e:
            res["error"] = f"connection failed mid-scan: {e}"
    return res


def grade(res, name):
    pol = PROFILES[name]
    v, w = [], []
    if "error" in res:
        return ["unreachable: " + res["error"]], w
    for p, ok in res["protocols"].items():
        if ok and p not in pol["protocols"]:
            v.append(f"protocol {p} accepted")
    if not any(res["protocols"].get(p) for p in pol["protocols"]):
        v.append("none of the allowed protocols accepted: " + ", ".join(pol["protocols"]))
    for s in res["tls13_suites"]:
        if s not in pol["tls13_suites"]:
            v.append(f"TLSv1.3 suite {s} accepted")
    for p, ciphers in res["ciphers"].items():
        if p not in pol["protocols"]:
            continue  # already flagged at protocol level
        for c in ciphers:
            if c not in pol["tls12_ciphers"]:
                v.append(f"{p} cipher {c} accepted" + flag_str(c))
    for g in res["groups"]:
        if g in pol.get("groups_tolerated", []):
            w.append(f"group {g} accepted (deprecated draft)")
        elif g not in pol["groups"]:
            v.append(f"group {g} accepted")
    req = pol.get("groups_required_any", [])
    if req and not set(req) & set(res["groups"]):
        v.append("no post-quantum group accepted (want one of: " + ", ".join(req) + ")")
    dg = (res.get("default") or {}).get("group")
    if pol.get("default_group_pq") and dg not in PQ_GROUPS:
        v.append(f"browser-like handshake negotiates non-PQ group {dg}")
    if res.get("server_prefers_pq") is False and res["groups_pq"]:
        w.append("server follows client group order (a client listing classical groups first gets no PQ)")

    c = res.get("cert") or {}
    issues = []
    if c.get("error"):
        w.append("certificate: " + c["error"])
    elif c:
        if c.get("verify") not in ("ok", "not checked (no hostname)"):
            w.append(f"certificate does not verify: {c['verify']}")
        if c.get("days_left", 999) < 14:
            w.append(f"certificate expires in {c['days_left']} days")
        alg = c.get("key_alg")
        if alg not in pol.get("cert_key_algs", [alg]):
            issues.append(f"certificate key {alg} (want {', '.join(pol['cert_key_algs'])})")
        if alg in ("RSA", "RSA-PSS") and c.get("key_bits", 0) < pol.get("cert_rsa_min_bits", 0):
            issues.append(f"certificate RSA key {c['key_bits']} bits < {pol['cert_rsa_min_bits']}")
        if alg == "EC" and c.get("key_bits", 0) < pol.get("cert_ec_min_bits", 0):
            issues.append(f"certificate EC key {c['key_bits']} bits < {pol['cert_ec_min_bits']}")
        if "SHA1" in (c.get("sig_alg") or "").upper().replace("-", ""):
            issues.append(f"certificate signed with {c['sig_alg']}")
    (v if pol.get("cert_enforce") else w).extend(issues)
    return v, w


def cipher_flags(name):
    f = []
    if any(x in name for x in ("NULL", "ADH", "AECDH", "anon")): f.append("no-auth/no-enc")
    if any(x in name for x in ("RC4", "DES", "EXP", "IDEA", "RC2")): f.append("broken")
    if not any(x in name for x in ("GCM", "CHACHA", "CCM", "NULL", "RC4")): f.append("CBC")
    if name.endswith(("-SHA", "-MD5")): f.append("SHA1/MD5-MAC")
    if not any(x in name for x in ("ECDHE", "DHE", "EDH")): f.append("no-PFS")
    return f


def flag_str(name):
    f = cipher_flags(name)
    return f" [{', '.join(f)}]" if f else ""


# --------------------------------------------------------------------------- input

def parse_target(spec, sni=None, connect=None, profile=None):
    spec = spec.strip()
    if "://" in spec:
        u = urlsplit(spec)
        host = u.hostname
        port = u.port or {"https": 443, "ldaps": 636, "imaps": 993, "smtps": 465, "pop3s": 995}.get(u.scheme, 443)
    elif spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        port = int(rest.lstrip(":") or 443)
    elif spec.count(":") == 1:
        host, port = spec.split(":")
        port = int(port)
    else:
        host, port = spec, 443
    if not host:
        raise ValueError(f"cannot parse target {spec!r}")
    return Target(host, port, sni=sni or None, connect=connect or None, profile=profile or None,
                  label=f"{host}:{port}" + (f" via {connect}" if connect else ""))


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [r for r in csv.reader(fh) if r and r[0].strip() and not r[0].lstrip().startswith("#")]
    if not rows:
        return []
    head = [c.strip().lower() for c in rows[0]]
    key = next((k for k in ("target", "url", "host") if k in head), None)
    out = []
    if key:
        for r in rows[1:]:
            d = dict(zip(head, (c.strip() for c in r)))
            spec = d[key] + (f":{d['port']}" if d.get("port") and "://" not in d[key] else "")
            out.append(parse_target(spec, d.get("sni"), d.get("connect"), d.get("profile")))
    else:
        for r in rows:
            r = [c.strip() for c in r] + ["", ""]
            out.append(parse_target(r[0], r[1], r[2]))
    return out


# --------------------------------------------------------------------------- output

class C:
    on = False
    @classmethod
    def w(cls, code, s): return f"\033[{code}m{s}\033[0m" if cls.on else s
    @classmethod
    def red(cls, s): return cls.w("31", s)
    @classmethod
    def green(cls, s): return cls.w("32", s)
    @classmethod
    def yellow(cls, s): return cls.w("33", s)
    @classmethod
    def bold(cls, s): return cls.w("1", s)


def report(res):
    out = []
    status = C.green("PASS") if res.get("pass") else C.red("FAIL")
    sni = f"  sni={res['sni']}" if res.get("sni") and res["sni"] != res["host"] else ""
    out.append(C.bold(f"{res['target']}{sni}") + f"  [{res['profile']}]  {status}")
    if "error" in res:
        out.append("  " + C.red(res["error"]))
        return "\n".join(out)
    pol = PROFILES[res["profile"]]

    def mark(item, allowed):
        return C.green(item) if item in allowed else C.red(item)

    protos = [mark(p, pol["protocols"]) for p, ok in res["protocols"].items() if ok]
    out.append(f"  {'Protocols':<12} {' '.join(protos) or C.red('none')}")
    d = res.get("default") or {}
    if d:
        g = d.get("group")
        out.append(f"  {'Default':<12} {d.get('protocol')} {d.get('cipher')} "
                   + (C.green(f"{g} (PQ)") if g in PQ_GROUPS else C.yellow(str(g))))
    if res["tls13_suites"]:
        out.append(f"  {'TLSv1.3':<12} " + " ".join(mark(s, pol["tls13_suites"]) for s in res["tls13_suites"]))
    for p, ciphers in res["ciphers"].items():
        if not ciphers:
            continue
        order = f"  ({res['cipher_order']} order)" if p == "TLSv1.2" and res.get("cipher_order") else ""
        out.append(f"  {p:<12} {len(ciphers)} ciphers{order}")
        for c in ciphers:
            ok = p in pol["protocols"] and c in pol["tls12_ciphers"]
            out.append(f"  {'':<14}{(C.green if ok else C.red)(c)}{C.yellow(flag_str(c))}")
    groups = [(C.green if g in pol["groups"] else C.yellow if g in pol.get("groups_tolerated", []) else C.red)
              (g + ("*" if g in PQ_GROUPS else "")) for g in res["groups"]]
    out.append(f"  {'Groups':<12} {' '.join(groups) or 'none'}   (* = post-quantum)")
    c = res.get("cert") or {}
    if c and not c.get("error"):
        key = c.get("key_alg", "?") + (f" {c['curve']}" if c.get("curve") else
                                       f" {c['key_bits']}" if c.get("key_bits") else "")
        out.append(f"  {'Certificate':<12} {key}, {c.get('sig_alg')}, CN={c.get('subject_cn')}, "
                   f"expires {c.get('not_after')} ({c.get('days_left')}d), verify: {c.get('verify')}")
    for x in res["violations"]:
        out.append("  " + C.red("x " + x))
    for x in res["warnings"]:
        out.append("  " + C.yellow("! " + x))
    return "\n".join(out)


def write_csv(path, results):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        wr = csv.writer(fh)
        wr.writerow(["target", "sni", "connect", "profile", "result", "protocols", "default_group",
                     "pq_groups", "violations", "warnings"])
        for r in results:
            wr.writerow([r["target"], r.get("sni") or "", r.get("connect") or "", r["profile"],
                         "ERROR" if "error" in r else "PASS" if r["pass"] else "FAIL",
                         " ".join(p for p, ok in r.get("protocols", {}).items() if ok),
                         (r.get("default") or {}).get("group") or "",
                         " ".join(r.get("groups_pq", [])),
                         "; ".join(r["violations"]), "; ".join(r["warnings"])])


# --------------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Audit TLS protocols/ciphers/key-exchange groups (incl. post-quantum ML-KEM) "
                    "against a hardening profile.",
        epilog="profiles: compat (TLS1.2+1.3, AEAD, PQ required) | hardened (TLS1.3 only, "
               "AES-256/ChaCha20, PQ required; default) | cnsa2 (NSA CNSA 2.0: ML-KEM-1024, "
               "AES-256-GCM, ML-DSA-87 cert)\n\nexamples:\n"
               "  tls_audit.py https://example.com\n"
               "  tls_audit.py example.com:8443 --profile compat\n"
               "  tls_audit.py example.com --connect 203.0.113.10    # test origin behind a CDN\n"
               "  tls_audit.py sites.csv --csv-out results.csv --json-out results.json",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="URL, host[:port], or path to a CSV file")
    ap.add_argument("-p", "--profile", choices=sorted(PROFILES), default="hardened")
    ap.add_argument("--sni", help="SNI to send (single target; default: the hostname)")
    ap.add_argument("--connect", help="IP/host to connect to instead of the target host (single target)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the text report")
    ap.add_argument("--json-out", metavar="FILE", help="also write full JSON results to FILE")
    ap.add_argument("--csv-out", metavar="FILE", help="also write a one-line-per-target CSV summary")
    ap.add_argument("--timeout", type=float, default=8.0, help="per-connection timeout, seconds (8)")
    ap.add_argument("-w", "--workers", type=int, default=8, help="parallel probes per target (8)")
    ap.add_argument("-P", "--parallel", type=int, default=4, help="targets scanned in parallel (4)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--show-profile", action="store_true", help="print the selected profile and exit")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    if a.show_profile:
        print(json.dumps({a.profile: PROFILES[a.profile]}, indent=2))
        return 0

    targets = []
    for spec in a.targets:
        try:
            if os.path.isfile(spec):
                targets += read_csv(spec)
            else:
                targets.append(parse_target(spec, a.sni, a.connect))
        except (ValueError, KeyError) as e:
            ap.error(f"{spec}: {e}")
    if (a.sni or a.connect) and len(targets) > 1:
        ap.error("--sni/--connect only make sense with a single target (use CSV columns instead)")

    if not a.json and not a.no_color and sys.stdout.isatty():
        if os.name == "nt":
            os.system("")  # enable ANSI escapes on Windows consoles
        C.on = True

    def run(t):
        t.timeout = a.timeout
        res = audit(t, a.workers)
        res["profile"] = t.profile or a.profile
        if res["profile"] not in PROFILES:
            res["error"] = f"unknown profile {res['profile']!r}"
            res["profile"] = a.profile
        res["violations"], res["warnings"] = grade(res, res["profile"])
        res["pass"] = not res["violations"]
        if not a.json:
            print(report(res) + "\n", flush=True)
        return res

    with ThreadPoolExecutor(max_workers=max(1, a.parallel)) as pool:
        results = list(pool.map(run, targets))

    if a.json:
        print(json.dumps(results, indent=2))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
    if a.csv_out:
        write_csv(a.csv_out, results)

    if not a.json and len(results) > 1:
        n_pass = sum(1 for r in results if r["pass"])
        print(C.bold(f"{n_pass}/{len(results)} targets pass"))
    if any("error" in r for r in results):
        return 2
    return 0 if all(r["pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
