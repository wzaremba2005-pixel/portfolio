#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct {
    char     name[128];
    uint32_t ssn;
    int      hooked;
} SyscallInfo;

typedef struct {
    SyscallInfo *data;
    size_t       count;
    size_t       cap;
} SyscallVec;

static int vec_push(SyscallVec *v, const char *name, uint32_t ssn, int hooked) {
    if (v->count == v->cap) {
        size_t newcap = v->cap ? v->cap * 2 : 256;
        SyscallInfo *p = (SyscallInfo*)realloc(v->data, newcap * sizeof(SyscallInfo));
        if (!p) return 0;
        v->data = p;
        v->cap  = newcap;
    }
    strncpy(v->data[v->count].name, name, sizeof(v->data[v->count].name) - 1);
    v->data[v->count].name[sizeof(v->data[v->count].name) - 1] = '\0';
    v->data[v->count].ssn    = ssn;
    v->data[v->count].hooked = hooked;
    v->count++;
    return 1;
}

static int cmp_ssn(const void *a, const void *b) {
    const SyscallInfo *x = (const SyscallInfo*)a;
    const SyscallInfo *y = (const SyscallInfo*)b;
    if (x->ssn < y->ssn) return -1;
    if (x->ssn > y->ssn) return  1;
    return strcmp(x->name, y->name);
}

static void get_build_info(char *out, size_t outsz) {
    HKEY  hKey;
    char  build[64] = {0};
    char  disp[64]  = {0};
    DWORD ubr = 0, sz, type;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        strncpy(out, "unknown", outsz - 1); out[outsz - 1] = '\0'; return;
    }
    sz = sizeof(build); type = 0; RegQueryValueExA(hKey, "CurrentBuildNumber", NULL, &type, (LPBYTE)build, &sz);
    sz = sizeof(ubr);   type = 0; RegQueryValueExA(hKey, "UBR", NULL, &type, (LPBYTE)&ubr, &sz);
    sz = sizeof(disp);  type = 0; RegQueryValueExA(hKey, "DisplayVersion", NULL, &type, (LPBYTE)disp, &sz);
    RegCloseKey(hKey);
    snprintf(out, outsz, "%s.%lu (%s)", build, (unsigned long)ubr, disp);
}

static uint8_t *resolve_jmps(uint8_t *p, int maxDepth) {
    int i;
    for (i = 0; i < maxDepth; ++i) {
        if (p[0] == 0xE9) { int32_t rel; memcpy(&rel, p + 1, 4); p = p + 5 + rel; continue; }
        if (p[0] == 0xEB) { int8_t rel = (int8_t)p[1]; p = p + 2 + rel; continue; }
        if (p[0] == 0xFF && p[1] == 0x25) { int32_t rel; memcpy(&rel, p + 2, 4); p = (uint8_t*)(*(uint64_t*)(p + 6 + rel)); continue; }
        if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25) { int32_t rel; memcpy(&rel, p + 3, 4); p = (uint8_t*)(*(uint64_t*)(p + 7 + rel)); continue; }
        break;
    }
    return p;
}

static int extract_ssn(uint8_t *fn, uint32_t *ssn, int *hooked) {
    uint8_t *orig = fn;
    uint8_t *p    = resolve_jmps(fn, 16);
    int k, j;
    *hooked = (p != orig);
    for (k = 0; k + 1 < 64; ++k) {
        if (p[k] == 0x0F && p[k + 1] == 0x05) {
            for (j = k - 1; j >= 0 && j >= k - 8; --j) {
                if (p[j] == 0xB8) {
                    uint32_t val; memcpy(&val, p + j + 1, 4);
                    if (val < 0x4000) { *ssn = val; return 1; }
                }
            }
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int csv = (argc > 1 && strcmp(argv[1], "--csv") == 0);
    HMODULE  ntdll;
    uint8_t *base;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    IMAGE_EXPORT_DIRECTORY *exp;
    DWORD *names, *funcs, *expRva, *expSize;
    WORD  *ords;
    DWORD i;
    SyscallVec vec = {0};
    int noPattern = 0;
    char build[128];

    if (sizeof(void*) != 8) { fprintf(stderr, "[!] Skompiluj jako x64.\n"); getchar(); return 1; }

    ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryA("ntdll.dll");
    if (!ntdll) { fprintf(stderr, "Brak ntdll.dll\n"); getchar(); return 1; }

    base = (uint8_t*)ntdll;
    dos  = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 1;
    nt   = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 1;
    
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        fprintf(stderr, "ntdll nie jest x64?\n"); getchar(); return 1;
    }

    expRva  = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    expSize = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!*expRva) { fprintf(stderr, "Brak export dir\n"); getchar(); return 1; }

    exp   = (IMAGE_EXPORT_DIRECTORY*)(base + *expRva);
    names = (DWORD*)(base + exp->AddressOfNames);
    funcs = (DWORD*)(base + exp->AddressOfFunctions);
    ords  = (WORD*) (base + exp->AddressOfNameOrdinals);

    for (i = 0; i < exp->NumberOfNames; ++i) {
        const char *name = (const char*)(base + names[i]);
        WORD   ord; DWORD rva; uint8_t *fn; uint32_t ssn; int hooked;

        if (name[0] != 'N' || name[1] != 't') continue;
        if (strncmp(name, "Ntdll", 5) == 0) continue;

        ord = ords[i]; rva = funcs[ord];
        if (rva == 0) continue;
        if (rva >= *expRva && rva < *expRva + *expSize) continue;

        fn = base + rva;
        if (extract_ssn(fn, &ssn, &hooked)) {
            if (!vec_push(&vec, name, ssn, hooked)) { fprintf(stderr, "OOM\n"); free(vec.data); getchar(); return 1; }
        } else { ++noPattern; }
    }

    qsort(vec.data, vec.count, sizeof(SyscallInfo), cmp_ssn);

    if (csv) {
        printf("ssn,name,hooked\n");
        for (i = 0; i < vec.count; ++i) printf("%lu,%s,%d\n", (unsigned long)vec.data[i].ssn, vec.data[i].name, vec.data[i].hooked ? 1 : 0);
    } else {
        get_build_info(build, sizeof(build));
        printf("=============================================\n");
        printf(" Syscall dumper (Twoja ntdll.dll)\n");
        printf("=============================================\n");
        printf("Build:   %s\n", build);
        printf("Znaleziono: %zu syscalli\n", vec.count);
        if (noPattern) printf("Nt* bez stubu: %d\n", noPattern);
        printf("---------------------------------------------\n");
        printf("SSN     Hook  Nazwa\n");
        printf("---------------------------------------------\n");
        for (i = 0; i < vec.count; ++i) {
            printf("0x%04lx  %s %s\n", (unsigned long)vec.data[i].ssn, vec.data[i].hooked ? "[HOOK]" : "      ", vec.data[i].name);
        }
    }

    free(vec.data);
    printf("\nNacisnij Enter, aby zamknac...\n"); // Zatrzymanie konsoli
    getchar();
    return 0;
}