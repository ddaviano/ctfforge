CC       = gcc
CFLAGS   = -std=c11 -Wall -Wextra -Wpedantic -g -MMD -MP
CPPFLAGS = -Iinclude
LDLIBS   = -lsqlite3 -lcurl -larchive -lelf

SANITIZE     = -fsanitize=address,undefined
TEST_CFLAGS  = $(CFLAGS) $(SANITIZE)
TEST_LDFLAGS = $(SANITIZE)

SRC    = src/main.c src/cli.c src/storage.c src/ingest.c src/utils.c \
         src/elf_triage.c \
         src/commands/cmd_list.c src/commands/cmd_show.c \
         src/commands/cmd_add.c src/commands/cmd_import.c \
         src/commands/cmd_edit.c src/commands/cmd_solve.c \
         src/commands/cmd_delete.c src/commands/cmd_path.c \
         src/commands/cmd_inspect.c src/commands/cmd_template.c \
         src/commands/cmd_stats.c src/commands/cmd_run.c src/commands/cmd_note.c \
				 src/commands/cmd_patch.c src/commands/cmd_scan.c src/ui.c \
				 src/sha256.c src/commands/cmd_gadgets.c src/commands/cmd_writeup.c \
				 src/commands/cmd_tui.c

OBJ    = $(SRC:.c=.o)
TARGET = build/ctfforge

TEST_SRC   = $(filter-out src/main.c, $(SRC))

ALL_TEST_FILES    = $(wildcard tests/test_*.c)
UNIT_FILES        = $(filter-out tests/test_download.c, $(ALL_TEST_FILES))
INTEGRATION_FILES = tests/test_download.c

UNIT_BIN          = $(patsubst tests/%.c,build/%,$(UNIT_FILES))
INTEGRATION_BIN   = $(patsubst tests/%.c,build/%,$(INTEGRATION_FILES))

all: $(TARGET)

$(TARGET): $(OBJ)
	@mkdir -p build
	$(CC) $(OBJ) -o $(TARGET) $(LDLIBS)

src/%.o: src/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

build/test_%: tests/test_%.c $(TEST_SRC)
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) $< $(TEST_SRC) -o $@ $(TEST_LDFLAGS) $(LDLIBS)

test: $(TARGET) $(UNIT_BIN)
	@for t in $(UNIT_BIN); do \
		echo "=== $$t ==="; \
		LSAN_OPTIONS=suppressions=.lsan_suppressions ./$$t || exit 1; \
		echo ""; \
	done
	@echo "[OK] Unit test success all."

test-integration: $(INTEGRATION_BIN)
	@for t in $(INTEGRATION_BIN); do \
		echo "=== $$t ==="; \
		LSAN_OPTIONS=suppressions=.lsan_suppressions ./$$t || exit 1; \
		echo ""; \
	done
	@echo "[OK] Integration test success."

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(OBJ)
	rm -f $(OBJ:.o=.d)
	rm -rf build/

PREFIX ?= $(HOME)/.local

install: $(TARGET)
	install -d $(PREFIX)/bin
	install -m 755 $(TARGET) $(PREFIX)/bin/ctfforge

uninstall:
	rm -f $(PREFIX)/bin/ctfforge

.PHONY: all test test-integration run install uninstall clean

-include $(OBJ:.o=.d)
