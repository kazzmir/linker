global foobar
global library_value

library_value:
  mov eax, 42
  ret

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
