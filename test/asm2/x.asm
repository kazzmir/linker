segment .text
  global _start

extern foobar

_start:
  ; exit(3)
  mov eax, 4
  call foobar
  call foobar
