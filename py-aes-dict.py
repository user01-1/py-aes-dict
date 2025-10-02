#!/usr/bin/env python3
import pyAesCrypt
import argparse
import os
import sys
import tempfile

BUFFER_SIZE = 64 * 1024

def try_password(enc_file: str, password: str) -> str | bool:
    fd, tmp_path = tempfile.mkstemp(prefix="aes_try_", suffix=".dec")
    os.close(fd)
    try:
        pyAesCrypt.decryptFile(enc_file, tmp_path, password, BUFFER_SIZE)
        return tmp_path
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass
        return False

def main():
    p = argparse.ArgumentParser(description="pyAesCrypt dictionary attack")
    p.add_argument("-t", "--target", required=True, help="Path to encrypted file (e.g. file.aes)")
    p.add_argument("-w", "--wordlist", required=True, help="Path to wordlist (one password per line)")
    p.add_argument("-o", "--out", required=True, help="Output filename for the recovered plaintext when found")
    p.add_argument("--start-line", type=int, default=1, help="Start from this line in wordlist (1-indexed)")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose: print each password attempt")
    args = p.parse_args()

    enc_file = args.target
    wordlist = args.wordlist
    out_file = args.out
    start_line = max(1, args.start_line)
    verbose = args.verbose

    if not os.path.isfile(enc_file):
        print("Encrypted file not found:", enc_file)
        sys.exit(1)
    if not os.path.isfile(wordlist):
        print("Wordlist file not found:", wordlist)
        sys.exit(1)

    total = None
    try:
        with open(wordlist, "rb") as f:
            total = sum(1 for _ in f)
    except Exception:
        total = None

    print(f"[*] Target: {enc_file}")
    print(f"[*] Wordlist: {wordlist}")
    if total:
        print(f"[*] Candidates: {total}")
    print("[*] Starting... (press Ctrl+C to stop)")
    if not verbose:
        print("[*] Verbose off: will only print when password is found.")

    try:
        with open(wordlist, "r", errors="ignore") as wf:
            for lineno, rawpw in enumerate(wf, start=1):
                if lineno < start_line:
                    continue
                pw = rawpw.rstrip("\r\n")
                if not pw:
                    continue
                if verbose:
                    if total:
                        print(f"[{lineno}/{total}] Trying: {pw}")
                    else:
                        print(f"[{lineno}] Trying: {pw}")
                result = try_password(enc_file, pw)
                if result:
                    try:
                        os.replace(result, out_file)
                    except Exception:
                        import shutil
                        shutil.copyfile(result, out_file)
                        os.remove(result)
                    print("[+] PASSWORD FOUND:", pw)
                    print("[+] Decrypted file saved to:", out_file)
                    return 0
    except KeyboardInterrupt:
        print("\n[-] Interrupted by user.")
        return 2

    print("[-] Password not found in wordlist.")
    return 1

if __name__ == "__main__":
    sys.exit(main())
