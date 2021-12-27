package elf

import (
    "testing"
    "io/ioutil"
    "os"
    _ "fmt"
    goelf "debug/elf"
)

func compareBytes(a []byte, b[]byte) int {
    a_len := len(a)
    b_len := len(b)

    longest := a_len
    if longest > b_len {
        longest = b_len
    }

    for i := 0; i < longest; i++ {
        if a[i] != b[i] {
            return i
        }
    }

    /* all the bytes match, so return the last existing byte */
    if a_len != b_len {
        if a_len < b_len {
            return a_len
        }
        return b_len
    }

    return -1
}

/* Load an elf file, write it back out, then compare the written elf file
 * to the original elf file and make sure they match byte for byte.
 */
func compareFiles(expected string, actual string, testing *testing.T){
    elfFile, err := goelf.Open(expected)
    if err != nil {
        testing.Fatalf("Could not open object file: %v", err)
    }

    output, err := os.Create(actual)
    if err != nil {
        testing.Fatalf("Could not create file: %v", err)
    }

    err = Write(convertElfFile(elfFile), output)
    output.Close()
    if err != nil {
        testing.Fatalf("Could not write elf to object file: %v", err)
    }

    originalData, err := ioutil.ReadFile(expected)
    if err != nil {
        testing.Fatalf("Could not read object file: %v", err)
    }

    writtenData, err := ioutil.ReadFile(actual)
    if err != nil {
        testing.Fatalf("Could not read object file: %v", err)
    }

    byteDifference := compareBytes(originalData, writtenData)
    if byteDifference != -1 {
        testing.Fatalf("%v and %v differ at byte 0x%x", expected, actual, byteDifference)
    }
}

func TestSimpleObjectFile(testing *testing.T){
    /*
    here, err := os.Getwd()
    if err == nil {
        fmt.Printf("Here %v", here)
    }
    */

    compareFiles("../../test/x.o", "test.o", testing)
}

func TestExecutableDynamic(testing *testing.T){
    compareFiles("../../test/x", "test-x", testing)
}

func TestExecutableStatic(testing *testing.T){
    compareFiles("../../test/x-static", "test-x-static", testing)
}

func TestSystemLs(testing *testing.T){
    compareFiles("../../test/ls", "test-ls", testing)
}

func TestSharedLibrary(testing *testing.T){
    compareFiles("../../test/libc-2.31.so", "test-libc.so", testing)
}
