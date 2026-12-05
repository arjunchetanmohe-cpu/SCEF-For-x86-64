#!/usr/bin/env bash
set -e

echo "[1/3] Installing build dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential liblz4-dev

echo "[2/3] Compiling UEFI-Polyglot secf toolchain..."
gcc -O2 -Wall -Wextra secf.c -llz4 -o secf
sudo cp secf /usr/local/bin/secf

echo "[3/3] Registering SECF polyglot magic bytes (SECF at offset 0x40) with Linux binfmt_misc..."
sudo mount -t binfmt_misc none /proc/sys/fs/binfmt_misc 2>/dev/null || true
echo -1 | sudo tee /proc/sys/fs/binfmt_misc/SECF >/dev/null 2>&1 || true
echo ':SECF:M:64:\x53\x45\x43\x46::/usr/local/bin/secf:' | sudo tee /proc/sys/fs/binfmt_misc/register >/dev/null

echo "Done! Every .secf file is now a valid UEFI PE32+ (MZ) binary AND native Linux/WSL executable."
