package elf

import (
    "testing"
    "io/ioutil"
    "os"
    "os/exec"
    goelf "debug/elf"
)

func compareBinaryFiles(expected string, actual string, testing *testing.T){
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

func TestSimpleAsm(testing *testing.T){
    input := "../../test/asm1/x.o"
    // expected := "../../test/asm1/x"

    inputElf, err := goelf.Open(input)
    if err != nil {
        testing.Fatalf("Could not open object file: %v", err)
    }

    created, err := CreateExecutable(inputElf)
    if err != nil {
        testing.Fatalf("Could not create executable: %v", err)
    }

    actual := "test-x-asm"

    output, err := os.Create(actual)
    if err != nil {
        testing.Fatalf("Could not create output file: %v", err)
    }
    
    err = Write(created, output)
    output.Close()
    if err != nil {
        testing.Fatalf("Could not write elf output: %v", err)
    }
    
    // compareBinaryFiles(expected, actual, testing)

    command := exec.Command("./" + actual)
    err = command.Run()
    exitErr, ok := err.(*exec.ExitError)
    if ok {
        if exitErr.ExitCode() != 3 {
            testing.Fatalf("%v did not run correctly. Exit code %v", actual, exitErr.ExitCode())
        }
    } else {
        testing.Fatalf("%v did not run: %v", actual, err)
    }
}
