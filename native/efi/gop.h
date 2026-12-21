#pragma once
// x64 console GOP for the pinned Mu/OpenVMM combination. Only the system
// console protocol is replaced. The physical GOP and VRAM mapping stay put.
// The parent application remains loaded through ExitBootServices or reset.
static const guid gop_id={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
enum { VRAM=8*1024*1024, BGRX=1, BOOT_DATA=4, BY_PROTOCOL=2 };
typedef struct {
    uint32_t version, width, height, format, masks[4], stride;
} mode_info;
typedef struct {
    uint32_t count, index;
    mode_info *info;
    size_t info_size;
    uint64_t base;
    size_t bytes;
} gop_mode;
typedef struct gop gop;
struct gop {
    status (EFI *query)(gop *,uint32_t,size_t *,mode_info **);
    status (EFI *set)(gop *,uint32_t);
    status (EFI *blt)(gop *,uint32_t *,uint32_t,size_t,size_t,size_t,size_t,size_t,size_t,size_t);
    gop_mode *mode;
};
_Static_assert(sizeof(mode_info)==36 && sizeof(gop_mode)==40 && sizeof(gop)==32,"GOP ABI");
static boot *pool;
static mode_info info;
static gop_mode mode;
static gop display;

static status EFI query(gop *self,uint32_t index,size_t *size,mode_info **out) {
    if(self!=&display || index || !size || !out) return ERROR(2);
    void *copy=NULL;
    status rc=pool->allocate_pool(BOOT_DATA,sizeof(info),&copy);
    if(rc) return rc;
    *out=copy;
    **out=info;
    *size=sizeof(info);
    return 0;
}

static int inside(size_t x,size_t y,size_t w,size_t h) {
    return x<info.width && y<info.height && w<=info.width-x && h<=info.height-y;
}

// Validate the final buffer address even for a nonzero row pitch or origin.
// The caller owns the buffer and is responsible for its allocation size.
static int buffer_ok(uint32_t *p,size_t x,size_t y,size_t w,size_t h,size_t pitch) {
    if(!p || x>SIZE_MAX/4-w || y>SIZE_MAX-h) return 0;
    size_t end=(x+w)*4;
    if(pitch<end || (uintptr_t)p>SIZE_MAX-end) return 0;
    return y+h-1 <= (SIZE_MAX-end-(uintptr_t)p)/pitch;
}

static status EFI blt(gop *self,uint32_t *p,uint32_t op,size_t sx,size_t sy,
                      size_t dx,size_t dy,size_t w,size_t h,size_t pitch) {
    if(self!=&display || op>3 || !w || !h || w>info.width || h>info.height) return ERROR(2);
    if(!pitch) pitch=w*4;
    if((op==1 || op==3) && !inside(sx,sy,w,h)) return ERROR(2);
    if(op!=1 && !inside(dx,dy,w,h)) return ERROR(2);
    if((op==0 && !p) || (op==1 && !buffer_ok(p,dx,dy,w,h,pitch)) ||
       (op==2 && !buffer_ok(p,sx,sy,w,h,pitch))) return ERROR(2);
    volatile uint32_t *screen=(volatile uint32_t *)(uintptr_t)mode.base;
    uint8_t *bytes=(uint8_t *)p;
    const uint32_t fill=op==0 ? *p : 0;
    for(size_t row=0; row<h; ++row) {
        size_t y=(op==3 && dy>sy) ? h-1-row : row;
        for(size_t col=0; col<w; ++col) {
            size_t x=(op==3 && sy==dy && dx>sx) ? w-1-col : col;
            uint32_t pixel=fill;
            if(op==1 || op==3) pixel=screen[(sy+y)*info.stride+sx+x];
            if(op==2) __builtin_memcpy(&pixel,bytes+(sy+y)*pitch+(sx+x)*4,4);
            if(op==1) __builtin_memcpy(bytes+(dy+y)*pitch+(dx+x)*4,&pixel,4);
            else screen[(dy+y)*info.stride+dx+x]=pixel;
        }
    }
    return 0;
}

static status EFI set(gop *self,uint32_t index) {
    uint32_t black=0;
    if(index) return ERROR(3);
    return blt(self,&black,0,0,0,0,0,info.width,info.height,0);
}

static int physical_mu(gop *device) {
    gop_mode *m=device ? device->mode : NULL;
    if(!m || m->count!=1 || m->index!=0 || !m->info || m->info_size<sizeof(mode_info))
        return 0;
    mode_info *i=m->info;
    return m->base && !(m->base&4095) && m->base<=0x100000000ULL-VRAM && m->bytes==VRAM &&
           i->version==0 && i->width==1024 && i->height==768 && i->stride==1024 && i->format==BGRX;
}

static const char *allowed(uint32_t w,uint32_t h) {
    if(w==1280 && h==720) return "OVM-GOP applied 1280x720";
    if(w==1280 && h==800) return "OVM-GOP applied 1280x800";
    if(w==1440 && h==900) return "OVM-GOP applied 1440x900";
    if(w==1600 && h==900) return "OVM-GOP applied 1600x900";
    if(w==1920 && h==1080) return "OVM-GOP applied 1920x1080";
    return NULL;
}

static status configure_console(system_table *st,file *root) {
    file *f=NULL;
    status rc=root->open(root,&f,u"\\EFI\\OVM\\MODE.BIN",1,0);
    if(rc) return rc;
    uint32_t request[3]={0};
    size_t size=sizeof(request);
    rc=f->read(f,&size,request);
    f->close(f);
    if(rc) return rc;
    if(size!=8) return ERROR(2);
    uint32_t w=request[0],h=request[1];
    const char *marker=allowed(w,h);
    if(!marker || (uint64_t)w*h*4>VRAM) return ERROR(3);
    boot *bs=st->bs;
    gop *old=NULL;
    rc=bs->handle(st->output_handle,&gop_id,(void **)&old);
    if(rc || !old) return ERROR(14);
    size_t count=0;
    void **handles=NULL;
    rc=bs->locate(BY_PROTOCOL,&gop_id,NULL,&count,&handles);
    if(rc) return rc;
    uint64_t base=0;
    // Refuse to guess between multiple adapters. On this firmware there
    // are exactly two instances, ConSplitter and the video device.
    if(count==2) {
        for(size_t i=0;i<count;i++) {
            gop *other=NULL;
            if(handles[i]!=st->output_handle &&
               !bs->handle(handles[i],&gop_id,(void **)&other) && physical_mu(other)) {
                if(base) { base=0; break; }
                base=other->mode->base;
            }
        }
    }
    bs->free_pool(handles);
    if(!base) return ERROR(3);
    pool=bs;
    info=(mode_info){.width=w,.height=h,.format=BGRX,.stride=w};
    mode=(gop_mode){1,0,&info,sizeof(info),base,(size_t)w*h*4};
    display=(gop){query,set,blt,&mode};
    rc=bs->reinstall(st->output_handle,&gop_id,old,&display);
    if(rc) return rc;
    line(marker);
    return 0;
}
