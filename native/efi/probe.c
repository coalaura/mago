#include "uefi.h"
static void hex(char *s,uint32_t x,unsigned n) {
    while(n) { s[--n]=digits[x&15]; x>>=4; }
}
static void report(const char *key,uint32_t x) {
    char buf[64]; unsigned n=0;
    while (*key && n<54) buf[n++]=*key++;
    buf[n++]=' '; hex(buf+n,x,8); buf[n+8]=0; line(buf);
}
static uint32_t leaf(uint32_t id) {
    uint32_t a,b,c,d;
    __cpuid_count(id,0,a,b,c,d);
    char s[]="CPUID ........ ........ ........ ........ ........";
    hex(s+6,id,8); hex(s+15,a,8); hex(s+24,b,8); hex(s+33,c,8); hex(s+42,d,8);
    line(s);
    return a;
}
static void caches(uint32_t id) {
    for(uint32_t i=0;i<16;i++){
        uint32_t a,b,c,d;
        __cpuid_count(id,i,a,b,c,d);
        char s[]="CACHE ........ ........ ........ ........ ........ ........";
        hex(s+6,id,8); hex(s+15,i,8); hex(s+24,a,8);
        hex(s+33,b,8); hex(s+42,c,8); hex(s+51,d,8);
        line(s);
        if(!(a&31)) break;
    }
}
static int same(const void *p,const void *q,size_t n) {
    const uint8_t *a=p,*b=q;
    for(size_t i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}
static uint64_t readle(const uint8_t *p,unsigned n) {
    uint64_t x=0;
    while(n) x=(x<<8)|p[--n];
    return x;
}
static int sumok(const uint8_t *p,size_t n) {
    uint8_t x=0;
    for(size_t i=0;i<n;i++) x+=p[i];
    return x==0;
}
static size_t length(const uint8_t *t) {
    if(!t) return 0;
    size_t n=readle(t+4,4);
    return n>=36 && n<=1048576 && sumok(t,n) ? n : 0;
}
// OpenCore's Microsoft Hv branch reads these MSRs. Only sample at CPL0
// when both the access privilege and the availability bit are advertised.
static void clocks(void) {
    uint32_t a,b,c,d,lo,hi;
    uint16_t cs;
    __asm__ volatile ("mov %%cs,%0" : "=r"(cs));
    __cpuid_count(0x40000000,0,a,b,c,d);
    if((cs&3) || b!=0x7263694d || c!=0x666f736f || d!=0x76482074) return;
    __cpuid_count(0x40000001,0,a,b,c,d);
    if(a!=0x31237648) return;
    __cpuid_count(0x40000003,0,a,b,c,d);
    if(!(a&(1u<<11)) || !(d&(1u<<8))) return;
    for(uint32_t i=0;i<2;i++) {
        line(i ? "READ_APIC" : "READ_TSC");
        __asm__ volatile ("rdmsr" : "=a"(lo),"=d"(hi) : "c"(0x40000022u+i));
        report(i ? "APIC_HI" : "TSC_HI",hi);
        report(i ? "APIC_LO" : "TSC_LO",lo);
    }
}
static int inspect(const uint8_t *r) {
    if(!r || !same(r,"RSD PTR ",8) || r[15]<2 || !sumok(r,20) ||
       readle(r+20,4)!=36 || !sumok(r,36)) return 1;
    const uint8_t *x=(void*)readle(r+24,8);
    size_t n=length(x);
    if(!n || !same(x,"XSDT",4) || (n-36)%8) return 2;
    const uint8_t *dsdt=NULL;
    for(size_t i=36;i<n;i+=8) {
        const uint8_t *t=(void*)readle(x+i,8);
        size_t len=length(t);
        if(!len) return 3;
        char tag[]="ACPI ....";
        for(unsigned j=0;j<4;j++) tag[5+j]=t[j];
        report(tag,len);
        if(same(t,"SSDT",4) || same(t,"APIC",4) || same(t,"MCFG",4) || same(t,"FACP",4)) {
            for(size_t off=0;off<len;off+=24) {
                char row[64]="AUX ........ ";
                hex(row+4,off,8);
                for(unsigned j=0;j<24 && off+j<len;j++) hex(row+13+2*j,t[off+j],2);
                line(row);
            }
        }
        if(same(t,"FACP",4) && len>=44) {
            uint64_t addr=len>=148 ? readle(t+140,8) : 0;
            dsdt=(void*)(addr ? addr : readle(t+40,4));
        }
    }
    n=length(dsdt);
    if(!n || !same(dsdt,"DSDT",4)) return 4;
    report("DSDT",n);
    for(size_t i=0;i<n;i+=24) {
        char s[64]="AML ........ ";
        hex(s+4,i,8);
        for(unsigned j=0;j<24 && i+j<n;j++) hex(s+13+2*j,dsdt[i+j],2);
        line(s);
    }
    return 0;
}
status EFI efi_main(void *handle,system_table *st) {
    (void)handle;
    static const guid acpi={0x8868e871,0xe4f1,0x11d3,{0xbc,0x22,0,0x80,0xc7,0x3c,0x88,0x81}};
    console=st->out;
    line("OVM-PROBE 1");
    uint32_t max=leaf(0);
    leaf(1);
    if(max>=7) leaf(7);
    if(max>=0x0b) leaf(0x0b);
    if(max>=0x15) leaf(0x15);
    uint32_t ext=leaf(0x80000000);
    if(ext>=0x80000007) leaf(0x80000007);
    if(ext>=0x80000008) leaf(0x80000008);
    if(max>=4) caches(4);
    if(ext>=0x8000001d) caches(0x8000001d);
    if(ext>=0x8000001e) leaf(0x8000001e);
    uint32_t hv=leaf(0x40000000);
    if(hv>=0x40000001 && hv<0x40010000) {
        leaf(0x40000001);
        if(hv>=0x40000003) leaf(0x40000003);
        if(hv>=0x40000010) leaf(0x40000010);
    }
    static const guid block={0x964e5b21,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
    static const guid gop={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
    for(unsigned i=0;i<2;i++) {
        void **handles=NULL;
        size_t count=0;
        status rc=st->bs->locate(2,i ? &gop : &block,NULL,&count,&handles);
        report(i ? "GOP" : "BLOCK_IO",rc ? 0 : count);
        if(!rc) st->bs->free_pool(handles);
        else report("LOCATE_ERROR",(uint32_t)rc);
    }
    int result=5;
    for(size_t i=0;i<st->count;i++) {
        if(same(&st->tables[i].id,&acpi,16)) {
            result=inspect(st->tables[i].table);
            break;
        }
    }
    if(hv>=0x40000003 && hv<0x40010000) clocks();
    report("OVM-END",result);
    st->rt->reset(2,0,0,NULL);
    return result ? (1ULL<<63)|1 : 0;
}
