#Software Executable and Compressible Format (.secf)

 Files Included
- `secf.c`: Complete single file C toolchain (`image`, `pack`, `extract`, `info`, `run`).
- `Makefile`: Clean build & install rules.
- `install.sh`: One-click WSL/Linux setup script (installs `liblz4-dev`, compiles `secf`, and registers `SECF` magic bytes with the kernel).
- `register_windows.ps1`: Registers `.secf` double-click execution in Windows Explorer.

#This is how you can use .SCEF for your OS (WSL / Linux)
1. save all downloaded files into a folder.
2. Go to WSL/Linux Terminal,  and run this
   ```bash
   sed -i 's/\r$//' install.sh Makefile secf.c
   chmod +x install.sh
   ./install.sh
   ```
3. optional (Windows Explorer double-click support): right-click `register_windows.ps1` -> **Run with PowerShell**.

4. info
*Allows Either directly executable x86_64 code or Entire Operating Systems with UEFI/BIOS boot signatures and stuff
*Supports either uncompressed or OTG Decompression
*Supports standard x86 UEFI
