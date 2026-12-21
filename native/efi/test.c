// Userspace test with stubbed UEFI services. No host firmware or VM access.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loader.c"

static mode_info initial={.width=1024, .height=768, .format=BGRX, .stride=1024};
static gop_mode physical={1,0,&initial,sizeof(initial),0,VRAM};
static gop device={.mode=&physical},splitter;
static gop *current;
static uint32_t *ram;
static uint32_t dimensions[3];
static size_t file_size;
static status reinstall_status;
static unsigned resets,starts;
static char event[64];
static int image,volume;
static uint8_t end_path[]={0x7f,0xff,4,0};
static loaded_image launcher={.device=&volume};

static status EFI say(output *o,const uint16_t *msg) {
    (void)o;
    char text[96]={0};
    for(size_t i=0;msg[i] && i<sizeof(text)-1;i++) text[i]=(char)msg[i];
    if(strncmp(text,"OVM-GOP ",8)==0) {
        size_t n=strcspn(text,"\r\n");
        assert(n<sizeof(event));
        memcpy(event,text,n);
        event[n]=0;
    }
    return 0;
}
static status EFI open_file(file *d,file **f,const char16_t *name,uint64_t access,uint64_t attr) {
    assert(access==1 && !attr);
    assert(!memcmp(name,u"\\EFI\\",10));
    *f=d;
    return 0;
}
static status EFI close_file(file *f) { (void)f; return 0; }
static status EFI read_file(file *f,size_t *n,void *buf) {
    (void)f;
    if(*n>12) { *n=1; *(uint8_t*)buf=0; return 0; }
    assert(*n==12 && file_size<=12);
    memcpy(buf,dimensions,file_size);
    *n=file_size;
    return 0;
}
static file directory={.open=open_file,.close=close_file,.read=read_file};
static status EFI open_root(fs *disk,file **out) { (void)disk; *out=&directory; return 0; }
static fs disk={.root=open_root};
static status EFI get(void *h,const guid *id,void **out) {
    if(h==&image && id->a==loaded_id.a) *out=&launcher;
    else if(h==&volume && id->a==path_id.a) *out=end_path;
    else if(h==&volume && id->a==fs_id.a) *out=&disk;
    else if(h==&device && id->a==gop_id.a) *out=&device;
    else if(h==&splitter && id->a==gop_id.a) *out=current;
    else return ERROR(14);
    return 0;
}
static status EFI alloc(uint32_t type,size_t n,void **out) {
    assert(type==4);
    *out=malloc(n);
    assert(*out);
    return 0;
}
static status EFI release(void *p) { free(p); return 0; }
static status EFI locate(int type,const guid *id,void *key,size_t *n,void ***out) {
    assert(!key && type==2 && !memcmp(id,&gop_id,sizeof(guid)));
    *n=2;
    *out=malloc(2*sizeof(void*));
    (*out)[0]=&splitter;
    (*out)[1]=&device;
    return 0;
}
static status EFI replace(void *h,const guid *id,void *old,void *next) {
    assert(h==&splitter && old==current && !memcmp(id,&gop_id,sizeof(guid)));
    if(!reinstall_status) current=next;
    return reinstall_status;
}
static status EFI load_child(uint8_t policy,void *parent,void *path,void *data,size_t n,void **child) {
    assert(!policy && parent==&image && path && ((starts<2 && n==1 && data) || (starts==2 && !n && !data)));
    *child=&image;
    return 0;
}
static status EFI run_child(void *child,size_t *size,uint16_t **data) {
    assert(child==&image && !size && !data);
    ++starts;
    return 0;
}
static void EFI reset(uint32_t type,status rc,size_t n,void *p) {
    assert(type==2 && !rc && !n && !p);
    ++resets;
}
typedef status (EFI *entrypoint)(void *,system_table *);
static void trial(entrypoint entry,uint32_t w,uint32_t h,int success) {
    boot services={.locate=locate,.handle=get,.reinstall=replace,.allocate_pool=alloc,
                   .free_pool=release,.load=load_child,.start=run_child};
    runtime rt={.reset=reset};
    output out={.write=say};
    system_table st={.output_handle=&splitter,.out=&out,.bs=&services,.rt=&rt};
    current=&splitter;
    starts=resets=0;
    event[0]=0;
    dimensions[0]=w;
    dimensions[1]=h;
    assert(!entry(&image,&st));
    assert(starts==3 && resets==1 && initial.width==1024 && initial.height==768);
    if(!success) {
        assert(current==&splitter && !strcmp(event,"OVM-GOP fallback 1024x768"));
        return;
    }
    gop *d=current;
    char text[64];
    snprintf(text,sizeof(text),"OVM-GOP applied %ux%u",w,h);
    assert(!strcmp(event,text) && d!=&splitter && d->mode->count==1);
    uint64_t pixels=(uint64_t)w*h;
    assert(d->mode->base==physical.base && d->mode->bytes==pixels*sizeof(*ram));
    size_t size=0;
    mode_info *i=NULL;
    assert(d->query(d,1,&size,&i) && d->set(d,1));
    assert(!d->query(d,0,&size,&i) && size==sizeof(*i));
    assert(i->stride==w && i->width==w && i->height==h && i->format==1 && i!=d->mode->info);
    free(i);
    ram[pixels]=123;
    assert(!d->set(d,0) && ram[pixels-1]==0 && ram[pixels]==123);
    uint32_t buf[8]={0x112233,2,3,4,5,6,7,8};
    assert(!d->blt(d,buf,0,0,0,w-1,h-1,1,1,0) && ram[pixels-1]==buf[0]);
    assert(d->blt(d,buf,0,0,0,w-1,h-1,2,1,0) && ram[pixels]==123);
    assert(!d->blt(d,buf,2,0,0,0,0,4,2,0));
    assert(!memcmp(ram,buf,16) && !memcmp(ram+w,buf+4,16));
    assert(!d->blt(d,NULL,3,0,0,1,0,3,1,0) && ram[3]==3 && ram[1]==buf[0]);
    assert(!d->blt(d,NULL,3,0,0,0,1,4,2,0) && ram[2*w]==5);
    assert(!d->blt(d,buf,1,0,2,1,1,2,1,16) && buf[5]==5 && buf[6]==6);
    assert(d->blt(d,buf,1,0,0,SIZE_MAX,SIZE_MAX,1,2,4));
    assert(d->blt(d,buf,2,0,0,0,0,2,2,4));
    assert(d->blt(d,buf,2,0,0,0,0,2,2,SIZE_MAX));
    assert(d->blt(d,buf,1,SIZE_MAX,0,0,0,1,1,0));
    assert(d->blt(d,NULL,0,0,0,0,0,1,1,0));
    assert(d->blt(d,buf,4,0,0,0,0,1,1,0));
}
void suite(entrypoint entry,uint32_t *memory) {
    ram=memory;
    physical.base=(uintptr_t)ram;
    file_size=8;
    trial(entry,1280,720,1);
    trial(entry,1280,800,1);
    trial(entry,1440,900,1);
    trial(entry,1600,900,1);
    trial(entry,1920,1080,1);
    trial(entry,2560,1440,0);
    trial(entry,0,0,0);
    file_size=7; trial(entry,1280,800,0);
    file_size=9; trial(entry,1280,800,0);
    file_size=8; physical.bytes=VRAM/2; trial(entry,1280,800,0);
    physical.bytes=VRAM; reinstall_status=ERROR(15); trial(entry,1280,800,0);
    reinstall_status=0; initial.format=3; trial(entry,1280,800,0);
    initial.format=BGRX;
    puts("GOP test passed (five boot modes, seven fallbacks, pool, pitch, overlap and bounds).");
}
#ifndef EXTERNAL_IMAGE
static uint32_t screen[VRAM/4] __attribute__((aligned(4096)));
int main(void) {
    suite(efi_main,screen);
}
#endif
