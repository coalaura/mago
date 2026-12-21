CFLAGS = -std=c11 -Os -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -fno-pie -fno-ident -mno-red-zone -maccumulate-outgoing-args -fshort-wchar -fpic
all: loader.efi standard.efi BOOTX64.EFI

loader.o: loader.c uefi.h gop.h
	gcc $(CFLAGS) -c $< -o $@

loader.efi standard.efi: %.efi: %.o
	ld -mi386pep --subsystem 10 --image-base 0x400000 --enable-reloc-section --no-insert-timestamp -e efi_main -o $@ $<

clean:
	rm -f *.o *.efi *.EFI test-gop
.PHONY: all clean

test: test.c loader.c uefi.h gop.h
	gcc -std=c11 -O2 -Wall -Wextra -Werror -fno-pie -no-pie -maccumulate-outgoing-args test.c -o test-gop
	./test-gop
	rm -f test-gop
.PHONY: test

standard.o: standard/loader.c standard/uefi.h
	cd standard && gcc $(CFLAGS) -c loader.c -o ../standard.o

BOOTX64.EFI: probe.c uefi.h
	gcc $(CFLAGS) -c $< -o probe.o
	ld -mi386pep --subsystem 10 --image-base 0x400000 --enable-reloc-section --no-insert-timestamp -e efi_main -o $@ probe.o
