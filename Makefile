CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Iinclude
LDLIBS  = -lcrypto
BIN     = bin

all: $(BIN)/keygen $(BIN)/rsa_encrypt $(BIN)/rsa_decrypt

$(BIN)/%: src/%.c src/common.c include/common.h | $(BIN)
	$(CC) $(CFLAGS) $< src/common.c -o $@ $(LDLIBS)

$(BIN):
	mkdir -p $(BIN)

test: all
	bash tests/run_tests.sh

clean:
	rm -rf $(BIN) keys/*.pem data/*.enc data/*.dec