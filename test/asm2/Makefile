x: x.asm y.asm
	nasm -f elf64 -d ELF_TYPE x.asm
	nasm -f elf64 -d ELF_TYPE y.asm
	ld x.o y.o -m elf_x86_64 -o x

clean:
	rm -f x.o y.o x
