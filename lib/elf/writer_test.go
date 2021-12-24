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

func TestSimple(testing *testing.T){
    /*
    here, err := os.Getwd()
    if err == nil {
        fmt.Printf("Here %v", here)
    }
    */

    objectFileOriginal := "../../test/x.o"

    elfFile, err := goelf.Open(objectFileOriginal)
    if err != nil {
        testing.Fatalf("Could not open object file: %v", err)
    }

    output, err := os.Create("test.o")
    if err != nil {
        testing.Fatalf("Could not create file: %v", err)
    }

    err = Write(elfFile, output)
    output.Close()
    if err != nil {
        testing.Fatalf("Could not write elf to object file: %v", err)
    }

    originalData, err := ioutil.ReadFile(objectFileOriginal)
    if err != nil {
        testing.Fatalf("Could not read object file: %v", err)
    }

    writtenData, err := ioutil.ReadFile("test.o")
    if err != nil {
        testing.Fatalf("Could not read object file: %v", err)
    }

    byteDifference := compareBytes(originalData, writtenData)
    if byteDifference != -1 {
        testing.Fatalf("%v and %v differ at byte 0x%x", objectFileOriginal, "test.o", byteDifference)
    }
}
