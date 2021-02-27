.PHONY: linker test

linker:
	go build ./cmd/linker

test:
	go test ./...

clean:
	rm -f linker
