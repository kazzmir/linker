segment .text
  global _start

_start:
  ; exit(3)
  mov ebx, 3
  mov eax, 1
  int 0x80
