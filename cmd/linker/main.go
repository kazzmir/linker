package main

import (
    "log"
    "flag"
    "fmt"
)

type LinkerArguments struct {
    OutputBinary string
}

func parseLinkerArguments() (LinkerArguments, error) {
    output := flag.String("output", "", "filename of output executable")

    flag.Parse()

    var arguments LinkerArguments
    if *output == "" {
        return LinkerArguments{}, fmt.Errorf("Expected a -output argument")
    }

    arguments.OutputBinary = *output

    return arguments, nil
}

func link(arguments LinkerArguments){
}

func main(){
    log.SetFlags(log.Lshortfile | log.Ldate | log.Lmicroseconds)

    /* when invoked as 'linker' this program will use its own argument parsing,
     * but when invoked as 'ld' or 'gold' or any other popular existing linked
     * the argument parsing will be compatible with that other program.
     */

    arguments, err := parseLinkerArguments()
    if err != nil {
        log.Fatal(err)
    }

    link(arguments)
}
