package elf

import (
    "testing"
    "io/ioutil"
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

func testLinkAndRun(testName string, inputs []string, exitCode int, testing *testing.T){
    var elfFiles []*goelf.File

    for _, input := range inputs {
        inputElf, err := goelf.Open(input)
        if err != nil {
            testing.Fatalf("Could not open object file: %v", err)
        }
        elfFiles = append(elfFiles, inputElf)
    }

    created, err := CreateExecutable(elfFiles)
    if err != nil {
        testing.Fatalf("Could not create executable: %v", err)
    }

    err = WriteExecutable(testName, created)
    if err != nil {
        testing.Fatalf("Could not write elf executable: %v", err)
    }
    
    // compareBinaryFiles(expected, actual, testing)

    command := exec.Command("./" + testName)
    err = command.Run()
    exitErr, ok := err.(*exec.ExitError)
    if ok {
        if exitErr.ExitCode() != exitCode {
            testing.Fatalf("%v did not run correctly. Exit code %v", testName, exitErr.ExitCode())
        }
    } else {
        testing.Fatalf("%v did not run: %v", testName, err)
    }

}

func TestSimpleAsmExecutable(testing *testing.T){
    testLinkAndRun("test-asm1", []string{"../../test/asm1/x.o"}, 3, testing)
}

func TestSimpleAsm2Executable(testing *testing.T){
    testLinkAndRun("test-asm2", []string{"../../test/asm2/x.o", "../../test/asm2/y.o"}, 4, testing)
}

func TestSimpleAsm3SharedLibrary(testing *testing.T){
    /* link y.o into liby.so using this codebase. then use gcc to compile x.c and link liby.so to
     * create x, run x and it should exit with code 4.
     */
    
    var elfFiles []*goelf.File
    exitCode := 4

    inputs := []string{"../../test/asm3/y.o"}

    for _, input := range inputs {
        inputElf, err := goelf.Open(input)
        if err != nil {
            testing.Fatalf("Could not open object file: %v", err)
        }
        elfFiles = append(elfFiles, inputElf)
    }

    created, err := CreateSharedLibrary(elfFiles)
    if err != nil {
        testing.Fatalf("Could not create executable: %v", err)
    }

    err = WriteSharedLibrary("liby.so", created)
    if err != nil {
        testing.Fatalf("Could not write elf executable: %v", err)
    }

    command := exec.Command("gcc", "../../test/asm3/x.c", "-L.", "-ly", "-o", "test-x3")
    err = command.Run()
    if err != nil {
        testing.Fatalf("could not invoke gcc: %v", err)
    }

    command = exec.Command("./test-x3")
    err = command.Run()
    exitErr, ok := err.(*exec.ExitError)
    if ok {
        if exitErr.ExitCode() != exitCode {
            testing.Fatalf("%v did not run correctly. Exit code %v", "test-asm3", exitErr.ExitCode())
        }
    } else {
        testing.Fatalf("%v did not run: %v", "test-asm3", err)
    }
}
