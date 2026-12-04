# DVDFAB.SYS LPE PoC - cross-build from Linux with MinGW-w64
#
#   make          build payload, generate payload.h, build loader into ../bin
#   make clean    remove build outputs
#
# The loader embeds the SYSTEM payload via
#     #include "payload.h"
# generated exactly by:
#     xxd -i payload.exe > payload.h
# so a lone lpe.exe is self-contained.
# Build without the embed (loader takes --payload <exe> instead) with:
#     make NO_EMBED=1

CC             = x86_64-w64-mingw32-gcc
STRIP          = x86_64-w64-mingw32-strip
CFLAGS         = -O2 -Wall -Wextra -DUNICODE -D_UNICODE
LDLIBS         = -ladvapi32
OUT            = ../bin

ifndef NO_EMBED
EMBED          = -DHAVE_BUILTIN_PAYLOAD
EMBED_DEP      = payload.h
endif

all: $(OUT)/lpe.exe $(OUT)/payload.exe

# payload (the image that ends up standing in for LogonUI.exe)
payload.exe: payload.c
	$(CC) $(CFLAGS) -s -o $@ $< $(LDLIBS)

# C byte array of the payload image (unsigned char payload_exe[];
# unsigned int payload_exe_len)
payload.h: payload.exe
	xxd -i $< > $@

# loader; depends on payload.h so the embed is always current
$(OUT)/lpe.exe: lpe.c $(EMBED_DEP) | $(OUT)
	$(CC) $(CFLAGS) $(EMBED) -municode -o $@ lpe.c $(LDLIBS)
	-$(STRIP) -s $@ 2>/dev/null || true

$(OUT)/payload.exe: payload.exe | $(OUT)
	cp -f $< $@
	-$(STRIP) -s $@ 2>/dev/null || true

$(OUT):
	mkdir -p $(OUT)

clean:
	rm -f $(OUT)/lpe.exe $(OUT)/payload.exe payload.exe payload.h

.PHONY: all clean
