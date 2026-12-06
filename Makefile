PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := 4k_spoof.elf
CFLAGS := -Wall -O2

all: $(ELF)

$(ELF): main.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(ELF)
