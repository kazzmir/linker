package elf

/* https://en.wikipedia.org/wiki/Executable_and_Linkable_Format
 *
 * Writes an ELF struct to a file.
 * Uses ELF definition from debug/elf
 */

import (
    "io"
    goelf "debug/elf"
)


func Write(file *goelf.File, writer io.Writer) error {

    _, err := writer.Write([]byte(goelf.ELFMAG))
    if err != nil {
        return err
    }

    return nil
}
