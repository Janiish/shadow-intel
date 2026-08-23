"""
High-speed deterministic observable extraction using boundary-checked regular expressions.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from src.schemas import CryptoWallet


class RegexThreatExtractor:
    """Deterministic, high-performance regex extractor for Cyber Threat Intelligence (CTI) observables."""

    # Disallowed/reserved IP addresses to suppress false positives
    EXCLUDED_IPS: set[str] = {
        "0.0.0.0",
        "127.0.0.1",
        "255.255.255.255",
    }

    # Common email top-level/second-level domain suffixes to filter out from general UPI patterns
    EMAIL_DOMAIN_SUFFIXES: set[str] = {
        "com", "org", "net", "edu", "gov", "mil", "io", "co", "info", "biz", "me", "ai"
    }

    def __init__(self) -> None:
        # IPv4 pattern with octet validation (0-255) and strict word boundaries
        self._ipv4_pattern = re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b"
        )

        # CVE pattern: CVE-YYYY-NNNN+
        self._cve_pattern = re.compile(
            r"\bCVE-[1-2][0-9]{3}-[0-9]{4,7}\b",
            re.IGNORECASE,
        )

        # Bitcoin Base58 (starts with 1 or 3, length 26-35)
        self._btc_base58_pattern = re.compile(
            r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b"
        )

        # Bitcoin Bech32 (starts with bc1, length 42-62)
        self._btc_bech32_pattern = re.compile(
            r"\bbc1[a-z0-9]{39,59}\b",
            re.IGNORECASE,
        )

        # Monero (starts with 4 or 8, length 95-106)
        self._xmr_pattern = re.compile(
            r"\b[48][1-9A-HJ-NP-Za-km-z]{94,105}\b"
        )

        # Hashes: Strict boundary hex patterns
        self._md5_pattern = re.compile(r"\b[a-fA-F0-9]{32}\b")
        self._sha1_pattern = re.compile(r"\b[a-fA-F0-9]{40}\b")
        self._sha256_pattern = re.compile(r"\b[a-fA-F0-9]{64}\b")

        # Indian UPI ID pattern: [username]@[bankhandle]
        self._upi_pattern = re.compile(
            r"\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}\b"
        )

    def extract_ips(self, text: str) -> list[str]:
        """Extract valid IPv4 addresses excluding reserved loopback, broadcast, and zero addresses."""
        raw_matches = self._ipv4_pattern.findall(text)
        valid_ips: list[str] = []
        seen: set[str] = set()

        for ip_str in raw_matches:
            if ip_str in self.EXCLUDED_IPS:
                continue
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
                # Additional sanity checks
                if ip_str not in seen:
                    seen.add(ip_str)
                    valid_ips.append(str(ip_obj))
            except ipaddress.AddressValueError:
                continue

        return valid_ips

    def extract_cves(self, text: str) -> list[str]:
        """Extract CVE identifiers in standardized uppercase format."""
        matches = self._cve_pattern.findall(text)
        cves: list[str] = []
        seen: set[str] = set()

        for match in matches:
            cve_upper = match.upper()
            if cve_upper not in seen:
                seen.add(cve_upper)
                cves.append(cve_upper)

        return cves

    def extract_crypto_wallets(self, text: str) -> list[CryptoWallet]:
        """Extract Bitcoin (Base58, Bech32) and Monero cryptocurrency wallet addresses."""
        wallets: list[CryptoWallet] = []
        seen_addresses: set[str] = set()

        # Monero (XMR)
        for xmr in self._xmr_pattern.findall(text):
            if xmr not in seen_addresses:
                seen_addresses.add(xmr)
                wallets.append(CryptoWallet(currency="XMR", address=xmr))

        # Bitcoin (BTC) Bech32
        for btc_bech32 in self._btc_bech32_pattern.findall(text):
            btc_bech32_clean = btc_bech32.lower()
            if btc_bech32_clean not in seen_addresses:
                seen_addresses.add(btc_bech32_clean)
                wallets.append(CryptoWallet(currency="BTC", address=btc_bech32_clean))

        # Bitcoin (BTC) Base58
        for btc_b58 in self._btc_base58_pattern.findall(text):
            # Avoid duplicate or prefix collision with XMR
            if btc_b58 not in seen_addresses:
                seen_addresses.add(btc_b58)
                wallets.append(CryptoWallet(currency="BTC", address=btc_b58))

        return wallets

    def extract_hashes(self, text: str) -> dict[str, list[str]]:
        """Extract MD5, SHA-1, and SHA-256 cryptographic hashes without substring collisions."""
        # Find all 64-char hashes first (SHA-256)
        sha256_matches = self._sha256_pattern.findall(text)
        sha256_list = list(dict.fromkeys(h.lower() for h in sha256_matches))

        # Find 40-char hashes (SHA-1)
        sha1_matches = self._sha1_pattern.findall(text)
        sha1_list = list(dict.fromkeys(h.lower() for h in sha1_matches))

        # Find 32-char hashes (MD5)
        md5_matches = self._md5_pattern.findall(text)
        md5_list = list(dict.fromkeys(h.lower() for h in md5_matches))

        return {
            "md5": md5_list,
            "sha1": sha1_list,
            "sha256": sha256_list,
        }

    def extract_upi_ids(self, text: str) -> list[str]:
        """Extract Indian UPI virtual payment addresses, filtering out standard email address domains."""
        matches = self._upi_pattern.findall(text)
        upi_ids: list[str] = []
        seen: set[str] = set()

        for match in matches:
            parts = match.split("@")
            if len(parts) != 2:
                continue
            username, handle = parts
            handle_lower = handle.lower()

            # Ignore if handle is a generic top-level domain from typical email formats
            if handle_lower in self.EMAIL_DOMAIN_SUFFIXES:
                continue

            normalized_upi = f"{username}@{handle_lower}"
            if normalized_upi not in seen:
                seen.add(normalized_upi)
                upi_ids.append(normalized_upi)

        return upi_ids

    def extract_all(self, text: str) -> dict[str, Any]:
        """
        Execute all deterministic extraction routines and return a structured dictionary.

        Returns:
            dict containing ip_addresses, cves, crypto_wallets, upi_ids, and hashes.
        """
        if not text or not isinstance(text, str):
            return {
                "ip_addresses": [],
                "cves": [],
                "crypto_wallets": [],
                "upi_ids": [],
                "hashes": {"md5": [], "sha1": [], "sha256": []},
            }

        return {
            "ip_addresses": self.extract_ips(text),
            "cves": self.extract_cves(text),
            "crypto_wallets": self.extract_crypto_wallets(text),
            "upi_ids": self.extract_upi_ids(text),
            "hashes": self.extract_hashes(text),
        }
