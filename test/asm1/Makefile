x: x.asm
	nasm -f elf64 -d ELF_TYPE x.asm
	ld x.o -m elf_x86_64 -o x

clean:
	rm -f x.o x
