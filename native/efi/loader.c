// Fixed-volume x64 EFI launcher. No service hooks or policy overrides.
#include "uefi.h"
#include <uchar.h>
#define ERROR(n) ((1ULL<<63)|(n))
typedef struct {
    uint32_t revision;
    void *parent, *system, *device;
} loaded_image;
typedef struct file file;
struct file {
    uint64_t revision;
    status (EFI *open)(file *,file **,const char16_t *,uint64_t,uint64_t);
    status (EFI *close)(file *);
    void *delete_file;
    status (EFI *read)(file *,size_t *,void *);
};
typedef struct fs fs;
struct fs {
    uint64_t revision;
    status (EFI *root)(fs *,file **);
};
static const guid loaded_id={0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static const guid path_id={0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static const guid fs_id={0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static uint8_t buffer[256*1024] __attribute__((aligned(16)));
static uint8_t paths[3][4096];

static void log_status(const char *label,status code) {
    char msg[88]="OVM-LOAD ";
    unsigned n=9;
    while (*label && n<68) msg[n++]=*label++;
    msg[n++]=' ';
    for(int i=60;i>=0;i-=4) msg[n++]=digits[(code>>i)&15];
    msg[n]=0;
    line(msg);
}

// Replace the volume's end node with a FilePath node and a new end node.
static status make_path(uint8_t *dst,const uint8_t *volume,const char16_t *name) {
    size_t off=0;
    while (off<=sizeof(paths[0])-4) {
        const uint8_t *node=volume+off;
        size_t len=node[2]+256u*node[3];
        if(len<4 || len>sizeof(paths[0])-off) return ERROR(2);
        if(node[0]==0x7f) {
            if(node[1]!=0xff || len!=4) return ERROR(3);
            size_t units=1;
            while(name[units-1]) units++;
            size_t size=4+2*units;
            if(size+4>sizeof(paths[0])-off) return ERROR(5);
            uint8_t *p=dst+off;
            p[0]=4; p[1]=4; p[2]=(uint8_t)size; p[3]=(uint8_t)(size>>8);
            for(size_t i=0;i<units;i++){
                p[4+2*i]=(uint8_t)name[i];
                p[5+2*i]=(uint8_t)(name[i]>>8);
            }
            for(size_t i=0;i<4;i++) p[size+i]=node[i];
            return 0;
        }
        for(size_t i=0;i<len;i++) dst[off+i]=node[i];
        off+=len;
    }
    return ERROR(2);
}

static status driver(boot *bs,void *parent,file *root,const char16_t *name,void *path,int index) {
    file *f=NULL;
    status rc=root->open(root,&f,name,1,0);
    if(rc) return rc;
    size_t n=sizeof(buffer);
    rc=f->read(f,&n,buffer);
    f->close(f);
    if(rc) return rc;
    if(!n || n>=sizeof(buffer)) return ERROR(4);
    void *child=NULL;
#ifdef COMPARE_NULL_PATH
    // Diagnostic control only. Never start the control image.
    if(index==0) {
        rc=bs->load(0,parent,NULL,buffer,n,&child);
        log_status("runtime.buffer-null",rc);
        if(child) {
            status u=bs->unload(child);
            if(u) return u;
            child=NULL;
        }
    }
#endif
    rc=bs->load(0,parent,path,buffer,n,&child);
    log_status(index ? "hfs.buffer-path":"runtime.buffer-path",rc);
    if(rc) return rc;
    rc=bs->start(child,NULL,NULL);
    log_status(index ? "hfs.start":"runtime.start",rc);
    return rc;
}

#include "gop.h"

static status run(void *parent,system_table *st) {
    boot *bs=st->bs;
    loaded_image *self=NULL;
    status rc=bs->handle(parent,&loaded_id,(void**)&self);
    if(rc) return rc;
    uint8_t *volume=NULL;
    rc=bs->handle(self->device,&path_id,(void**)&volume);
    if(rc) return rc;
    const char16_t *names[3]={u"\\EFI\\OC\\Drivers\\OpenRuntime.efi",u"\\EFI\\OC\\Drivers\\OpenHfsPlus.efi",u"\\EFI\\OC\\OpenCore.efi"};
    for(int i=0;i<3;i++) {
        rc=make_path(paths[i],volume,names[i]);
        if(rc) return rc;
    }
    fs *disk=NULL;
    rc=bs->handle(self->device,&fs_id,(void**)&disk);
    if(rc) return rc;
    file *root=NULL;
    rc=disk->root(disk,&root);
    if(rc) return rc;
    for(int i=0;i<2 && !rc;i++) rc=driver(bs,parent,root,names[i],paths[i],i);
    if(!rc) {
        status mode=configure_console(st,root);
        if(mode) {
            log_status("gop",mode);
            line("OVM-GOP fallback 1024x768");
        }
    }
    root->close(root);
    if(rc) return rc;
    void *oc=NULL;
    rc=bs->load(0,parent,paths[2],NULL,0,&oc);
    log_status("opencore.file",rc);
    if(rc) return rc;
    return bs->start(oc,NULL,NULL);
}

status EFI efi_main(void *parent,system_table *st) {
    console=st->out;
    line("OVM-PATH 1");
    status rc=run(parent,st);
    log_status("returned",rc);
    st->rt->reset(2,rc,0,NULL);
    return rc;
}
