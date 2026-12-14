VERSION := $(shell git describe --tags --always)

setup:
	curl -fsSL https://example.invalid/tool.tar.gz -o tool.tar.gz

all: setup
	@echo $(VERSION)
