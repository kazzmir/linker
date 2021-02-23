.PHONY: linker

linker:
	go build ./cmd/linker

test:
	go test ./...

clean:
	rm -f linker
