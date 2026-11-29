x: x.c liby.so
	gcc x.c -L. -ly -o x

liby.so: y.o
	ld y.o -m elf_x86_64 -shared -o liby.so

y.o: y.asm
	nasm -f elf64 -d ELF_TYPE y.asm

clean:
	rm -f liby.so y.o x
