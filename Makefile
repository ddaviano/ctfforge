CC       = gcc
CFLAGS   = -std=c11 -Wall -Wextra -Wpedantic -g
CPPFLAGS = -Iinclude
LDFLAGS  = -lsqlite3 -lcurl -larchive

SANITIZE     = -fsanitize=address,undefined
TEST_CFLAGS  = $(CFLAGS) $(SANITIZE)
TEST_LDFLAGS = $(LDFLAGS) $(SANITIZE)

SRC    = src/main.c src/cli.c src/storage.c src/ingest.c src/utils.c \
         src/commands/cmd_list.c src/commands/cmd_show.c \
         src/commands/cmd_add.c src/commands/cmd_import.c
OBJ    = $(SRC:.c=.o)
TARGET = build/ctfforge
HEADER = include/ctfforge.h

TEST_SRC   = $(filter-out src/main.c, $(SRC))
TEST_FILES = $(wildcard tests/test_*.c)
TEST_BIN   = $(patsubst tests/%.c,build/%,$(TEST_FILES))

all: $(TARGET)

$(TARGET): $(OBJ)
	@mkdir -p build
	$(CC) $(LDFLAGS) $(OBJ) -o $(TARGET)

src/%.o: src/%.c $(HEADER)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

build/test_%: tests/test_%.c $(HEADER) $(TEST_SRC)
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) $< $(TEST_SRC) -o $@ $(TEST_LDFLAGS)

test: $(TEST_BIN)
	@for t in $(TEST_BIN); do \
		echo "=== $$t ==="; \
		ASAN_OPTIONS=detect_leaks=0 ./$$t || exit 1; \
		echo ""; \
	done
	@echo "✅ Semua test lulus"

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(OBJ)
	rm -rf build/

.PHONY: all test run clean
