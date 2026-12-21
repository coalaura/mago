#pragma once
// Freestanding x64 UEFI application. Firmware owns all tables until shutdown.
#include <stddef.h>
#include <stdint.h>
#include <cpuid.h>
#define EFI __attribute__((ms_abi))
typedef uint64_t status;
typedef struct { uint32_t a; uint16_t b,c; uint8_t d[8]; } guid;
typedef struct { guid id; uint8_t *table; } entry;
typedef struct output {
    void *reset;
    status (EFI *write)(struct output *, const uint16_t *);
} output;
typedef struct {
    uint8_t header[24];
    void *functions[10];
    void (EFI *reset)(uint32_t, status, size_t, void *);
} runtime;
typedef struct {
    uint8_t header[24];
    void *prefix[5];
    status (EFI *allocate_pool)(uint32_t, size_t, void **);
    status (EFI *free_pool)(void *);
    void *events[6];
    void *install;
    status (EFI *reinstall)(void *,const guid *,void *,void *);
    void *uninstall;
    status (EFI *handle)(void *,const guid *,void **);
    void *until_load[5];
    status (EFI *load)(uint8_t,void *,void *,void *,size_t,void **);
    status (EFI *start)(void *,size_t *,uint16_t **);
    void *exit_image;
    status (EFI *unload)(void *);
    void *until_locate[10];
    status (EFI *locate)(int, const guid *, void *, size_t *, void ***);
} boot;
_Static_assert(offsetof(boot, allocate_pool)==64, "AllocatePool");
_Static_assert(offsetof(boot, reinstall)==136, "ReinstallProtocolInterface");
_Static_assert(offsetof(boot, handle)==152, "HandleProtocol");
_Static_assert(offsetof(boot, load)==200, "LoadImage");
_Static_assert(offsetof(boot, start)==208, "StartImage");
_Static_assert(offsetof(boot, unload)==224, "UnloadImage");
_Static_assert(offsetof(boot, locate)==312, "LocateHandleBuffer");
typedef struct {
    uint8_t header[24];
    void *vendor;
    uint32_t revision;
    void *input_handle, *input, *output_handle;
    output *out;
    void *error_handle, *error;
    runtime *rt;
    boot *bs;
    size_t count;
    entry *tables;
} system_table;
_Static_assert(offsetof(system_table, tables)==112, "EFI_SYSTEM_TABLE");
_Static_assert(offsetof(runtime, reset)==104, "EFI_RUNTIME_SERVICES");
static output *console;
static const char *volatile digits="0123456789abcdef";
static void line(const char *s) {
    uint16_t buf[96];
    size_t n=0;
    while (*s && n<93) buf[n++]=(unsigned char)*s++;
    buf[n++]='\r'; buf[n++]='\n'; buf[n]=0;
    console->write(console,buf);
}
