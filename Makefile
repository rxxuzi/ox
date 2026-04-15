CC       = gcc
VERSION  = 0.1.0
CFLAGS   = -Wall -Wextra -O2 -DOX_BUILD='"ox/$(VERSION)"'
LDFLAGS  = -lssl -lcrypto -lncurses

SRC_DIR  = src
OUT_DIR  = out
OBJ_DIR  = $(OUT_DIR)/obj

SRCS     = main.c server.c client.c net.c crypto.c plain.c tui.c
HDRS     = $(wildcard $(SRC_DIR)/*.h)
OBJS     = $(SRCS:%.c=$(OBJ_DIR)/%.o)
BIN      = $(OUT_DIR)/ox

all: $(BIN)

$(BIN): $(OBJS) | $(OUT_DIR)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c $(HDRS) | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OUT_DIR) $(OBJ_DIR):
	mkdir -p $@

clean:
	rm -rf $(OUT_DIR)

fmt:
	clang-format -i $(SRC_DIR)/*.c $(SRC_DIR)/*.h

.PHONY: all clean fmt