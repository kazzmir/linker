global foobar

wrong:
  mov ebx, 3
  mov eax, 1
  int 0x80
  ret

foobar:
  mov ebx, 4
  mov eax, 1
  int 0x80
  ret
