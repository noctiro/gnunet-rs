.text
.macro inode64 base
.globl _\base
.private_extern _\base
_\base:
    jmp _\base\()$INODE64
.endm

inode64 fstat
inode64 fstatat
inode64 stat
inode64 lstat
inode64 opendir
inode64 fdopendir
inode64 readdir
inode64 rewinddir
