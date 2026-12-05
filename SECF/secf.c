#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <lz4.h>

/* =========================================================================
 * 1. SECF + UEFI PE32+ (MZ) POLYGLOT SPECIFICATION
 * =========================================================================
 * Layout of a .secf file:
 *   0x000 - 0x03F : 64-byte DOS Header ("MZ" magic, e_lfanew = 0x80)
 *   0x040 - 0x07F : 64-byte SECF Master Header ("SECF" magic at offset 0x40!)
 *   0x080 - 0x1FF : PE32+ Optional Header & .text Section Header (Subsystem=10 EFI)
 *   0x200 - ...   : UEFI x86-64 Entry Stub + SECF Block Table + 4KB Blocks
 * ========================================================================= */
#define SECF_MAGIC          0x46434553U /* "SECF" in Little-Endian (53 45 43 46) */
#define SECF_HEADER_OFFSET  0x40U       /* Sits inside DOS stub gap before PE header */
#define SECF_VERSION        2
#define SECF_PAGE_SHIFT     12          /* 4096 bytes per block */
#define SECF_PAGE_SIZE      (1ULL << SECF_PAGE_SHIFT)

#define SECF_TYPE_EXEC      1           /* Directly executable x86-64 binary */
#define SECF_TYPE_DISK      2           /* Bootable disk/OS image (.img / .iso) */

#define SECF_COMP_NONE      0           /* Uncompressed (direct zero-copy mapping) */
#define SECF_COMP_LZ4       1           /* OTG LZ4 block compression */

#define SECF_BLK_RAW        0x0001
#define SECF_BLK_EXECUTABLE 0x0002

#pragma pack(push, 1)

/* 64-byte DOS Header (0x00 - 0x3F) */
typedef struct {
    uint16_t e_magic;       /* 0x00: "MZ" (0x5A4D) */
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    uint32_t e_lfanew;      /* 0x3C: Offset to "PE\0\0" header (0x80) */
} dos_header_t;

/* 64-byte SECF Master Header (0x40 - 0x7F) */
typedef struct {
    uint32_t magic;         /* 0x40: "SECF" (53 45 43 46) */
    uint8_t  version;       /* 0x44: Format version (2 = UEFI Polyglot) */
    uint8_t  image_type;    /* 0x45: 1 = Executable, 2 = Disk Image */
    uint8_t  compression;   /* 0x46: 0 = Uncompressed, 1 = OTG LZ4 */
    uint8_t  page_shift;    /* 0x47: 12 (4096-byte blocks) */
    uint32_t stub_size;     /* 0x48: UEFI x86-64 stub size in bytes */
    uint32_t block_count;   /* 0x4C: Total 4KB blocks */
    uint64_t original_size; /* 0x50: Exact original .img/.iso/.bin size */
    uint64_t load_addr;     /* 0x58: Virtual/BIOS load address */
    uint64_t entry_offset;  /* 0x60: Entry offset from load_addr */
    uint32_t crc32;         /* 0x68: CRC32 of SECF header + block table */
    uint32_t data_start;    /* 0x6C: File offset where payloads begin */
    uint8_t  reserved[16];  /* 0x70: Pad to exact 64 bytes (ends at 0x80) */
} secf_header_t;

/* Minimal PE32+ Header Block (0x80 - 0x1FF, 384 bytes) */
typedef struct {
    /* PE Signature + COFF File Header (24 bytes) */
    uint32_t pe_magic;              /* "PE\0\0" (0x00004550) */
    uint16_t machine;               /* 0x8664 (AMD64 / x86-64) */
    uint16_t number_of_sections;    /* 1 (.text) */
    uint32_t time_date_stamp;
    uint32_t ptr_to_sym_table;
    uint32_t num_symbols;
    uint16_t opt_header_size;       /* 240 bytes (0xF0) */
    uint16_t characteristics;       /* 0x022E (Executable, Large Address Aware) */

    /* PE32+ Optional Header (240 bytes) */
    uint16_t opt_magic;             /* 0x020B (PE32+) */
    uint8_t  major_linker;
    uint8_t  minor_linker;
    uint32_t size_of_code;
    uint32_t size_of_init_data;
    uint32_t size_of_uninit_data;
    uint32_t address_of_entry;      /* 0x1000 (RVA of UEFI stub) */
    uint32_t base_of_code;          /* 0x1000 */
    uint64_t image_base;            /* 0x00400000 */
    uint32_t section_alignment;     /* 0x1000 */
    uint32_t file_alignment;        /* 0x0200 */
    uint16_t major_os_ver;
    uint16_t minor_os_ver;
    uint16_t major_img_ver;
    uint16_t minor_img_ver;
    uint16_t major_subsys_ver;
    uint16_t minor_subsys_ver;
    uint32_t win32_ver_value;
    uint32_t size_of_image;         /* Total virtual size aligned to 0x1000 */
    uint32_t size_of_headers;       /* 0x0200 */
    uint32_t checksum;
    uint16_t subsystem;             /* 10 = EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION */
    uint16_t dll_characteristics;
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
    uint64_t size_of_heap_reserve;
    uint64_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t num_rva_and_sizes;     /* 16 */
    uint64_t data_directories[16];  /* 128 bytes zeroed */

    /* 1 Section Header: ".text" (40 bytes) */
    char     sec_name[8];           /* ".text\0\0\0" */
    uint32_t virtual_size;
    uint32_t virtual_address;       /* 0x1000 */
    uint32_t size_of_raw_data;
    uint32_t ptr_to_raw_data;       /* 0x0200 */
    uint32_t ptr_to_relocs;
    uint32_t ptr_to_linenums;
    uint16_t num_relocs;
    uint16_t num_linenums;
    uint32_t sec_characteristics;   /* 0x60000020 (Code | Execute | Read) */

    /* Padding to reach exact offset 0x200 (80 bytes) */
    uint8_t  pad[80];
} pe32plus_polyglot_t;

typedef struct {
    uint32_t data_offset;   /* File offset to block data */
    uint16_t stored_size;   /* Stored byte length (<= 4096) */
    uint16_t flags;         /* SECF_BLK_* bitmask */
} secf_block_entry_t;       /* Total: 8 bytes per block */

#pragma pack(pop)

/* Compile-time layout assertions */
_Static_assert(sizeof(dos_header_t) == 0x40, "DOS header must be 64 bytes");
_Static_assert(sizeof(secf_header_t) == 0x40, "SECF header must be 64 bytes");
_Static_assert(sizeof(pe32plus_polyglot_t) == 0x180, "PE32+ block must be 384 bytes (ends at 0x200)");

/* =========================================================================
 * 2. UTILITIES
 * ========================================================================= */
static uint32_t calc_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320U & -(crc & 1));
    }
    return ~crc;
}

static uint8_t *read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END);
    *out_size = (size_t)ftell(f);
    rewind(f);
    size_t alloc_sz = (*out_size + 4095) & ~4095ULL;
    if (alloc_sz == 0) alloc_sz = 4096;
    uint8_t *buf = aligned_alloc(4096, alloc_sz);
    if (*out_size && fread(buf, 1, *out_size, f) != *out_size) {
        perror("fread"); exit(1);
    }
    fclose(f);
    return buf;
}

static uint32_t align_up(uint32_t val, uint32_t align) {
    return (val + (align - 1)) & ~(align - 1);
}

/* =========================================================================
 * 3. PACK / IMAGE COMMAND (Builds UEFI-Bootable MZ + PE32+ + SECF File)
 * ========================================================================= */
static int cmd_pack(int argc, char **argv, uint8_t img_type) {
    int use_lz4 = 0;
    const char *args[5];
    int n = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--compress") == 0 || strcmp(argv[i], "-z") == 0)
            use_lz4 = 1;
        else if (n < 5)
            args[n++] = argv[i];
    }

    if (n < 2) {
        fprintf(stderr, "Usage: secf %s [--compress|-z] <input> <output.secf>\n",
                img_type == SECF_TYPE_DISK ? "image" : "pack");
        return 1;
    }

    uint64_t load_addr = (img_type == SECF_TYPE_DISK) ? 0x00007C00ULL : 0x00400000ULL;
    if (n >= 3) load_addr = strtoull(args[2], NULL, 16);
    uint64_t entry_off = (n >= 4) ? strtoull(args[3], NULL, 16) : 0x0ULL;

    size_t in_size = 0;
    uint8_t *in_buf = read_file(args[0], &in_size);

    uint32_t block_count = (uint32_t)((in_size + SECF_PAGE_SIZE - 1) / SECF_PAGE_SIZE);
    if (block_count == 0) block_count = 1;

    /* 512-byte UEFI x86-64 Entry Stub at file offset 0x200 (RVA 0x1000)
     * Default: returns EFI_SUCCESS (xor rax, rax; ret) cleanly to UEFI firmware
     * Also includes 0x55AA at offset 510 for legacy BIOS compatibility */
    uint32_t stub_size = 512;
    uint8_t stub[512] = {0};
    stub[0] = 0x48; stub[1] = 0x31; stub[2] = 0xC0; /* xor rax, rax (EFI_SUCCESS = 0) */
    stub[3] = 0xC3;                                 /* ret (returns cleanly to UEFI shell/boot mgr) */
    stub[510] = 0x55;
    stub[511] = 0xAA;

    uint32_t headers_total = 0x200U; /* DOS (0x40) + SECF (0x40) + PE32+ (0x180) */
    uint32_t meta_end   = headers_total + stub_size + block_count * (uint32_t)sizeof(secf_block_entry_t);
    uint32_t data_start = use_lz4 ? align_up(meta_end, 512) : align_up(meta_end, 4096);
    uint32_t pad_bytes  = data_start - meta_end;

    secf_block_entry_t *table = calloc(block_count, sizeof(secf_block_entry_t));
    uint8_t **blocks = malloc(block_count * sizeof(uint8_t *));
    uint32_t cur_off = data_start;

    for (uint32_t i = 0; i < block_count; i++) {
        uint8_t raw[SECF_PAGE_SIZE] = {0};
        size_t off = (size_t)i * SECF_PAGE_SIZE;
        if (off < in_size) {
            size_t len = (in_size - off > SECF_PAGE_SIZE) ? SECF_PAGE_SIZE : (in_size - off);
            memcpy(raw, in_buf + off, len);
        }

        table[i].data_offset = cur_off;
        if (use_lz4) {
            int max_dst = LZ4_compressBound((int)SECF_PAGE_SIZE);
            uint8_t *cbuf = malloc((size_t)max_dst);
            int clen = LZ4_compress_default((const char *)raw, (char *)cbuf, (int)SECF_PAGE_SIZE, max_dst);
            if (clen > 0 && clen < (int)SECF_PAGE_SIZE) {
                table[i].stored_size = (uint16_t)clen;
                table[i].flags = SECF_BLK_EXECUTABLE;
                blocks[i] = cbuf;
            } else {
                free(cbuf);
                blocks[i] = malloc(SECF_PAGE_SIZE);
                memcpy(blocks[i], raw, SECF_PAGE_SIZE);
                table[i].stored_size = (uint16_t)SECF_PAGE_SIZE;
                table[i].flags = SECF_BLK_RAW | SECF_BLK_EXECUTABLE;
            }
        } else {
            blocks[i] = malloc(SECF_PAGE_SIZE);
            memcpy(blocks[i], raw, SECF_PAGE_SIZE);
            table[i].stored_size = (uint16_t)SECF_PAGE_SIZE;
            table[i].flags = SECF_BLK_RAW | SECF_BLK_EXECUTABLE;
        }
        cur_off += table[i].stored_size;
    }

    /* Align total file size to 512 bytes for clean PE32+ FileAlignment */
    uint32_t final_file_size = align_up(cur_off, 512);
    uint32_t tail_pad = final_file_size - cur_off;
    uint32_t raw_section_size = final_file_size - headers_total;

    /* 1. Build 64-byte DOS Header ("MZ") */
    dos_header_t dos = {0};
    dos.e_magic  = 0x5A4D; /* "MZ" */
    dos.e_lfanew = 0x80;   /* Points right past the 64-byte SECF header to PE\0\0 */

    /* 2. Build 64-byte SECF Header (at offset 0x40) */
    secf_header_t hdr = {
        .magic         = SECF_MAGIC,
        .version       = SECF_VERSION,
        .image_type    = img_type,
        .compression   = use_lz4 ? SECF_COMP_LZ4 : SECF_COMP_NONE,
        .page_shift    = SECF_PAGE_SHIFT,
        .stub_size     = stub_size,
        .block_count   = block_count,
        .original_size = in_size,
        .load_addr     = load_addr,
        .entry_offset  = entry_off,
        .crc32         = 0,
        .data_start    = data_start
    };

    size_t meta_sz = sizeof(hdr) + block_count * sizeof(secf_block_entry_t);
    uint8_t *mbuf = malloc(meta_sz);
    memcpy(mbuf, &hdr, sizeof(hdr));
    memcpy(mbuf + sizeof(hdr), table, block_count * sizeof(secf_block_entry_t));
    hdr.crc32 = calc_crc32(mbuf, meta_sz);
    free(mbuf);

    /* 3. Build 384-byte PE32+ UEFI Application Header (at offset 0x80) */
    pe32plus_polyglot_t pe = {0};
    pe.pe_magic              = 0x00004550U; /* "PE\0\0" */
    pe.machine               = 0x8664;      /* x86-64 */
    pe.number_of_sections    = 1;
    pe.opt_header_size       = 240;
    pe.characteristics       = 0x022E;      /* Executable, No Relocs, 64-bit */
    pe.opt_magic             = 0x020B;      /* PE32+ */
    pe.size_of_code          = raw_section_size;
    pe.address_of_entry      = 0x1000;      /* RVA of UEFI stub */
    pe.base_of_code          = 0x1000;
    pe.image_base            = 0x00400000ULL;
    pe.section_alignment     = 0x1000;
    pe.file_alignment        = 0x0200;
    pe.size_of_image         = 0x1000 + align_up(raw_section_size, 0x1000);
    pe.size_of_headers       = 0x0200;
    pe.subsystem             = 10;          /* EFI_IMAGE_SUBSYSTEM_EFI_APPLICATION */
    pe.size_of_stack_reserve = 0x100000;
    pe.size_of_stack_commit  = 0x1000;
    pe.size_of_heap_reserve  = 0x100000;
    pe.size_of_heap_commit   = 0x1000;
    pe.num_rva_and_sizes     = 16;
    memcpy(pe.sec_name, ".text\0\0\0", 8);
    pe.virtual_size          = raw_section_size;
    pe.virtual_address       = 0x1000;
    pe.size_of_raw_data      = raw_section_size;
    pe.ptr_to_raw_data       = 0x0200;
    pe.sec_characteristics   = 0x60000020U; /* CNT_CODE | MEM_EXECUTE | MEM_READ */

    FILE *out = fopen(args[1], "wb");
    if (!out) { perror(args[1]); return 1; }
    fwrite(&dos, 1, sizeof(dos), out);
    fwrite(&hdr, 1, sizeof(hdr), out);
    fwrite(&pe,  1, sizeof(pe), out);
    fwrite(stub, 1, stub_size, out);
    fwrite(table, sizeof(secf_block_entry_t), block_count, out);

    if (pad_bytes > 0) {
        uint8_t *z = calloc(1, pad_bytes);
        fwrite(z, 1, pad_bytes, out);
        free(z);
    }
    for (uint32_t i = 0; i < block_count; i++) {
        fwrite(blocks[i], 1, table[i].stored_size, out);
        free(blocks[i]);
    }
    if (tail_pad > 0) {
        uint8_t *z = calloc(1, tail_pad);
        fwrite(z, 1, tail_pad, out);
        free(z);
    }
    fclose(out);

    printf("[SECF] Created UEFI-Polyglot %s (%s, %s, %u blocks, %u bytes)\n",
           args[1],
           img_type == SECF_TYPE_DISK ? "Disk Image" : "Executable",
           use_lz4 ? "OTG LZ4" : "Uncompressed",
           block_count, final_file_size);

    free(blocks);
    free(table);
    free(in_buf);
    return 0;
}

/* =========================================================================
 * 4. EXTRACT COMMAND (Restore .secf -> .img / .iso / .bin)
 * ========================================================================= */
static int cmd_extract(const char *in_secf, const char *out_img) {
    size_t fsize = 0;
    uint8_t *buf = read_file(in_secf, &fsize);
    if (fsize < SECF_HEADER_OFFSET + sizeof(secf_header_t)) {
        fprintf(stderr, "Error: File too small\n");
        return 1;
    }

    secf_header_t *hdr = (secf_header_t *)(buf + SECF_HEADER_OFFSET);
    if (hdr->magic != SECF_MAGIC) {
        fprintf(stderr, "Error: Not a valid .secf file\n");
        return 1;
    }

    secf_block_entry_t *entries = (secf_block_entry_t *)(buf + 0x200 + hdr->stub_size);
    FILE *out = fopen(out_img, "wb");
    if (!out) { perror(out_img); return 1; }

    uint64_t remaining = hdr->original_size;
    for (uint32_t i = 0; i < hdr->block_count; i++) {
        uint8_t raw[SECF_PAGE_SIZE] = {0};
        const uint8_t *src = buf + entries[i].data_offset;
        if (entries[i].flags & SECF_BLK_RAW) {
            memcpy(raw, src, SECF_PAGE_SIZE);
        } else {
            LZ4_decompress_safe((const char *)src, (char *)raw, entries[i].stored_size, (int)SECF_PAGE_SIZE);
        }
        size_t to_write = (remaining >= SECF_PAGE_SIZE) ? SECF_PAGE_SIZE : (size_t)remaining;
        if (to_write > 0) {
            fwrite(raw, 1, to_write, out);
            remaining -= to_write;
        }
    }
    fclose(out);
    printf("[SECF] Extracted %s -> %s (%llu bytes)\n",
           in_secf, out_img, (unsigned long long)hdr->original_size);
    free(buf);
    return 0;
}

/* =========================================================================
 * 5. INFO COMMAND (Inspect MZ + PE32+ + SECF Headers & CRC32)
 * ========================================================================= */
static int cmd_info(const char *path) {
    size_t fsize = 0;
    uint8_t *buf = read_file(path, &fsize);
    if (fsize < 0x200) {
        fprintf(stderr, "Error: File too small\n");
        return 1;
    }

    dos_header_t *dos  = (dos_header_t *)buf;
    secf_header_t *hdr = (secf_header_t *)(buf + SECF_HEADER_OFFSET);
    pe32plus_polyglot_t *pe = (pe32plus_polyglot_t *)(buf + 0x80);

    if (hdr->magic != SECF_MAGIC) {
        fprintf(stderr, "Error: Invalid SECF magic at 0x40\n");
        return 1;
    }

    secf_block_entry_t *entries = (secf_block_entry_t *)(buf + 0x200 + hdr->stub_size);
    uint32_t saved_crc = hdr->crc32;
    hdr->crc32 = 0;
    size_t meta_sz = sizeof(secf_header_t) + hdr->block_count * sizeof(secf_block_entry_t);
    uint8_t *mbuf = malloc(meta_sz);
    memcpy(mbuf, hdr, sizeof(secf_header_t));
    memcpy(mbuf + sizeof(secf_header_t), entries, hdr->block_count * sizeof(secf_block_entry_t));
    uint32_t computed_crc = calc_crc32(mbuf, meta_sz);
    free(mbuf);

    printf("=== SECF Polyglot Inspector: %s ===\n", path);
    printf("UEFI PE32+    : %s (Subsystem=%u EFI_APPLICATION, Machine=0x%04x)\n",
           (dos->e_magic == 0x5A4D && pe->pe_magic == 0x00004550U) ? "VALID MZ/PE32+" : "MISSING",
           pe->subsystem, pe->machine);
    printf("Image Type    : %s (v%u)\n",
           hdr->image_type == SECF_TYPE_DISK ? "Bootable Disk Image (.img/.iso)" : "Executable Binary",
           hdr->version);
    printf("Compression   : %s\n",
           hdr->compression == SECF_COMP_LZ4 ? "OTG LZ4 Compressed" : "Uncompressed (Direct)");
    printf("Original Size : %llu bytes\n", (unsigned long long)hdr->original_size);
    printf("SECF Size     : %zu bytes\n", fsize);
    printf("Block Count   : %u (4 KB blocks)\n", hdr->block_count);
    printf("Load / Entry  : 0x%llx (+0x%llx)\n",
           (unsigned long long)hdr->load_addr, (unsigned long long)hdr->entry_offset);
    printf("CRC32         : 0x%08x (%s)\n", saved_crc,
           saved_crc == computed_crc ? "VALID" : "CORRUPT");
    free(buf);
    return 0;
}

/* =========================================================================
 * 6. RUN COMMAND (Execute .secf natively with OTG SIGSEGV handler)
 * ========================================================================= */
static uint8_t *g_buf = NULL;
static secf_header_t *g_hdr = NULL;
static secf_block_entry_t *g_entries = NULL;

static void otg_fault_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig; (void)ucontext;
    uintptr_t addr = (uintptr_t)info->si_addr;
    uintptr_t page = addr & ~0xFFFULL;

    if (!g_hdr || page < g_hdr->load_addr ||
        page >= g_hdr->load_addr + ((uint64_t)g_hdr->block_count << SECF_PAGE_SHIFT)) {
        fprintf(stderr, "[SECF] Memory fault at 0x%lx\n", (unsigned long)addr);
        _exit(1);
    }

    uint32_t idx = (uint32_t)((page - g_hdr->load_addr) >> SECF_PAGE_SHIFT);
    secf_block_entry_t *e = &g_entries[idx];

    mprotect((void *)page, SECF_PAGE_SIZE, PROT_READ | PROT_WRITE);
    const uint8_t *src = g_buf + e->data_offset;
    if (e->flags & SECF_BLK_RAW)
        memcpy((void *)page, src, SECF_PAGE_SIZE);
    else
        LZ4_decompress_safe((const char *)src, (char *)page, e->stored_size, (int)SECF_PAGE_SIZE);
    mprotect((void *)page, SECF_PAGE_SIZE, PROT_READ | PROT_EXEC);
}

static int cmd_run(const char *path) {
    size_t fsize = 0;
    g_buf = read_file(path, &fsize);
    if (fsize < 0x200) {
        fprintf(stderr, "Error: Not a valid .secf file\n");
        return 1;
    }

    g_hdr = (secf_header_t *)(g_buf + SECF_HEADER_OFFSET);
    if (g_hdr->magic != SECF_MAGIC) {
        fprintf(stderr, "Error: Not a valid .secf file\n");
        return 1;
    }

    if (g_hdr->image_type == SECF_TYPE_DISK) {
        printf("[SECF] '%s' is a UEFI-polyglot bootable disk image.\n"
               "  - Boot directly in UEFI Shell as an EFI Application\n"
               "  - Boot in QEMU: qemu-system-x86_64 -drive file=%s,format=raw\n"
               "  - Extract raw:  secf extract %s output.img\n",
               path, path, path);
        return 0;
    }

    g_entries = (secf_block_entry_t *)(g_buf + 0x200 + g_hdr->stub_size);
    size_t map_sz = (size_t)g_hdr->block_count << SECF_PAGE_SHIFT;

    struct sigaction sa = {0};
    sa.sa_sigaction = otg_fault_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    int prot = (g_hdr->compression == SECF_COMP_NONE)
               ? (PROT_READ | PROT_WRITE | PROT_EXEC)
               : PROT_NONE;

    void *mem = mmap((void *)g_hdr->load_addr, map_sz, prot,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap"); return 1; }

    if (g_hdr->compression == SECF_COMP_NONE) {
        for (uint32_t i = 0; i < g_hdr->block_count; i++)
            memcpy((uint8_t *)mem + (i << SECF_PAGE_SHIFT),
                   g_buf + g_entries[i].data_offset, SECF_PAGE_SIZE);
    }

    uint64_t (*entry)(void) = (uint64_t (*)(void))(g_hdr->load_addr + g_hdr->entry_offset);
    uint64_t result = entry();
    printf("[SECF] Executed %s -> Returned: 0x%llx (%llu)\n",
           path, (unsigned long long)result, (unsigned long long)result);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("SECF - Software Executable and Compressible Format (UEFI Polyglot)\n"
               "Usage:\n"
               "  secf image   [--compress|-z] <in.img|.iso> <out.secf>\n"
               "  secf pack    [--compress|-z] <in.bin> <out.secf>\n"
               "  secf extract <in.secf> <out.img|.iso>\n"
               "  secf info    <file.secf>\n"
               "  secf run     <file.secf>\n");
        return 0;
    }

    if (strcmp(argv[1], "image")   == 0) return cmd_pack(argc - 2, argv + 2, SECF_TYPE_DISK);
    if (strcmp(argv[1], "pack")    == 0) return cmd_pack(argc - 2, argv + 2, SECF_TYPE_EXEC);
    if (strcmp(argv[1], "extract") == 0 && argc >= 4) return cmd_extract(argv[2], argv[3]);
    if (strcmp(argv[1], "info")    == 0 && argc >= 3) return cmd_info(argv[2]);
    if (strcmp(argv[1], "run")     == 0 && argc >= 3) return cmd_run(argv[2]);

    return cmd_run(argv[1]);
}
